"""LDAP connection manager for Active Directory."""

import base64
import importlib
import logging
import os
import ssl
import sys
import time
from threading import Lock
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple, TypeVar, Union

import ldap3
from ldap3 import ALL, ALL_ATTRIBUTES, BASE, LEVEL, SUBTREE, Connection, Server
from ldap3.core.exceptions import (
    LDAPBindError,
    LDAPCommunicationError,
    LDAPException,
    LDAPNoSuchObjectResult,
    LDAPSocketOpenError,
)
from ldap3.utils.dn import safe_rdn

from ..config.models import (
    ActiveDirectoryConfig,
    OrganizationalUnitsConfig,
    PerformanceConfig,
    SecurityConfig,
)
from ..redaction import redact

_T = TypeVar("_T")

_SCOPE_BY_INT: Dict[int, Literal["BASE", "LEVEL", "SUBTREE"]] = {
    0: BASE,
    1: LEVEL,
    2: SUBTREE,
}


class _CIDict(dict):
    """Dict with case-insensitive key lookup; keeps the original keys."""

    def _find(self, key: Any) -> Any:
        if isinstance(key, str):
            low = key.lower()
            for k in self.keys():
                if isinstance(k, str) and k.lower() == low:
                    return k
        return key

    def __getitem__(self, key: Any) -> Any:
        return super().__getitem__(self._find(key))

    def __contains__(self, key: Any) -> bool:
        return super().__contains__(self._find(key))

    def get(self, key: Any, default: Any = None) -> Any:
        return super().get(self._find(key), default)


logger = logging.getLogger("active-directory-mcp.ldap_manager")

# A connection idle this long is replaced before use: AD drops idle connections after
# MaxConnIdleTime (900 s by default), and load balancers and NAT devices often sooner.
_MAX_IDLE_SECONDS = 300


class KerberosLoginError(LDAPException):
    """The KDC refused the configured login; retrying it would only risk a lockout."""


def _import_gssapi() -> Any:
    """The ``gssapi`` package, refused when it cannot do channel binding with AD."""
    try:
        gssapi = importlib.import_module("gssapi")
    except ImportError as e:
        raise LDAPException(
            "auth 'kerberos' needs the 'gssapi' package (the 'kerberos' extra)"
        ) from e
    # Apple's GSS.framework lacks the MIT credential-store extension, and AD rejects the
    # channel bindings it sends ("AcceptSecurityContext error, data 57").
    if sys.platform == "darwin" and not hasattr(gssapi.raw, "acquire_cred_from"):
        raise LDAPException(
            "gssapi is built against macOS GSS.framework, whose channel bindings Active "
            "Directory rejects; rebuild it against MIT krb5 (see README, Kerberos)"
        )
    return gssapi


def _default_ca_locations() -> Dict[str, Any]:
    """CA locations for ``ldap3.Tls`` when no ``security.ca_cert_file`` is configured.

    ldap3 hands these to ``create_default_context``, which skips the system store as
    soon as any location is given, so certifi's bundle is combined with the system
    file and directory: public roots missing from the system store (and private CAs
    present only there) both verify. Without certifi, OpenSSL's defaults apply.
    """
    try:
        import certifi
    except ImportError:
        return {}
    paths = ssl.get_default_verify_paths()
    system_pem: Optional[str] = None
    if paths.cafile and os.path.isfile(paths.cafile):
        try:
            with open(paths.cafile, encoding="ascii", errors="ignore") as handle:
                system_pem = handle.read() or None
        except OSError as exc:
            logger.debug("system CA file unreadable: %s", exc)
    return {
        "ca_certs_file": certifi.where(),
        "ca_certs_path": paths.capath if paths.capath and os.path.isdir(paths.capath) else None,
        "ca_certs_data": system_pem,
    }


class LDAPManager:
    """
    LDAP connection manager for Active Directory operations.

    Provides connection pooling, automatic reconnection, and error handling
    for LDAP operations against Active Directory.
    """

    def __init__(
        self,
        ad_config: ActiveDirectoryConfig,
        security_config: SecurityConfig,
        performance_config: PerformanceConfig,
        organizational_units: Optional[OrganizationalUnitsConfig] = None,
    ):
        """
        Initialize LDAP manager.

        Args:
            ad_config: Active Directory configuration
            security_config: Security configuration
            performance_config: Performance configuration
            organizational_units: Default OUs for create operations; derived from the
                base DN when not given
        """
        self.ad_config = ad_config
        self.security_config = security_config
        self.performance_config = performance_config
        self.organizational_units = organizational_units or OrganizationalUnitsConfig.defaults_for(
            ad_config.base_dn
        )

        self._connection: Optional[Connection] = None
        self._last_used = 0.0
        self._server_pool: Optional[List[Server]] = None
        self._lock = Lock()

        self._setup_servers()

    def _setup_servers(self) -> None:
        """Setup TLS and the LDAP server pool."""
        try:
            self._tls_config: Optional[ldap3.Tls] = None
            if self.security_config.enable_tls:
                locations: Dict[str, Any] = (
                    {"ca_certs_file": self.security_config.ca_cert_file}
                    if self.security_config.ca_cert_file
                    else _default_ca_locations()
                )
                self._tls_config = ldap3.Tls(
                    validate=ssl.CERT_REQUIRED
                    if self.security_config.validate_certificate
                    else ssl.CERT_NONE,
                    **locations,
                )
            self._server_pool = self._build_servers()
            logger.info(f"Configured {len(self._server_pool)} LDAP servers")

        except Exception as e:
            logger.error(f"Error setting up LDAP servers: {e}")
            raise

    def _build_servers(self) -> List[Server]:
        """Fresh ``Server`` objects for the primary and pool URLs.

        A failed open makes ldap3 remember the address as unusable, so every later
        attempt on the same object fails with "invalid server address" instead of
        retrying; each connection attempt therefore gets new objects.
        """
        urls = [self.ad_config.server, *(self.ad_config.server_pool or [])]
        return [
            Server(
                url,
                get_info=ldap3.NONE if self.ad_config.skip_schema else ALL,
                tls=self._tls_config,
                connect_timeout=self.ad_config.timeout,
            )
            for url in urls
        ]

    def connect(self, max_attempts: Optional[int] = None) -> Connection:
        """
        Establish LDAP connection with retry logic.

        Args:
            max_attempts: Override ``performance.max_retries`` for this call (for
                passive probes that must not repeat failed binds).

        Returns:
            Connection: Active LDAP connection

        Raises:
            LDAPException: If connection fails after all retries
        """
        with self._lock:
            if self._connection and self._connection.bound:
                idle = time.monotonic() - self._last_used
                if idle < _MAX_IDLE_SECONDS:
                    self._last_used = time.monotonic()
                    return self._connection
                logger.info(f"Reopening the LDAP connection after {idle:.0f}s idle")
                stale, self._connection = self._connection, None
                try:
                    stale.unbind()
                except Exception as e:
                    logger.debug(f"Ignoring unbind error on an idle connection: {e}")

            first_error: Optional[Exception] = None
            last_error: Optional[Exception] = None
            attempts = (
                max_attempts if max_attempts is not None else self.performance_config.max_retries
            )
            kerberos = self.ad_config.auth == "kerberos"
            # Obtained before any retry: a refused password is never retried into a lockout.
            credentials = self._kerberos_credentials() if kerberos else None

            for attempt in range(attempts):
                try:
                    self._server_pool = self._build_servers()
                    # Try each server in the pool
                    for server in self._server_pool or []:
                        try:
                            logger.debug(f"Attempting connection to {server.host}:{server.port}")

                            if kerberos:
                                # The bind consumes the credentials; a later attempt needs new ones.
                                attempt_credentials, credentials = (
                                    credentials or self._kerberos_credentials(),
                                    None,
                                )
                                connection = self._kerberos_bind(server, attempt_credentials)
                                bound = True
                            else:
                                connection = Connection(
                                    server,
                                    user=self.ad_config.bind_dn,
                                    password=(
                                        self.ad_config.password.get_secret_value()
                                        if self.ad_config.password is not None
                                        else None
                                    ),
                                    auto_bind=self.ad_config.auto_bind,
                                    receive_timeout=self.ad_config.receive_timeout,
                                    authentication=ldap3.SIMPLE,
                                    check_names=not self.ad_config.skip_schema,
                                    raise_exceptions=True,
                                )

                                bound = connection.bind()

                            if bound:
                                self._connection = connection
                                self._last_used = time.monotonic()
                                logger.info(
                                    f"Successfully connected to {server.host}:{server.port}"
                                )
                                return connection
                            else:
                                logger.warning(f"Failed to bind to {server.host}:{server.port}")

                        except (LDAPSocketOpenError, LDAPBindError) as e:
                            logger.warning(f"Connection failed to {server.host}:{server.port}: {e}")
                            first_error = first_error or e
                            last_error = e
                            continue

                    # If we get here, all servers failed for this attempt
                    if attempt < attempts - 1:
                        logger.info(
                            f"Retry {attempt + 1}/{attempts} after "
                            f"{self.performance_config.retry_delay}s"
                        )
                        time.sleep(self.performance_config.retry_delay)

                except KerberosLoginError:
                    raise
                except Exception as e:
                    logger.error(f"Unexpected error during connection attempt {attempt + 1}: {e}")
                    first_error = first_error or e
                    last_error = e

                    if attempt < attempts - 1:
                        time.sleep(self.performance_config.retry_delay)

            # All attempts failed
            error_msg = f"Failed to connect to any LDAP server after {attempts} attempts"
            # The first failure carries the real cause (TLS, DNS, refused connection);
            # later ones may only echo it.
            if first_error is not None and str(first_error) != str(last_error):
                error_msg += f". First error: {redact(str(first_error))}"
            if last_error:
                error_msg += f". Last error: {redact(str(last_error))}"

            logger.error(error_msg)
            raise LDAPException(error_msg)

    def _kerberos_credentials(self) -> Any:
        """A new Kerberos TGT for the configured login, from its password, held in memory only.

        Nothing is written to the user's ticket cache, and every connection gets a fresh
        ticket, so the 4-hour non-renewable TGT of Protected Users never expires in use.
        """
        gssapi = _import_gssapi()
        principal = self.ad_config.kerberos_principal()
        if self.ad_config.password is None:
            raise KerberosLoginError(
                f"auth 'kerberos' needs the password of {principal} in active_directory.password"
            )
        name = gssapi.Name(principal, gssapi.NameType.kerberos_principal)
        try:
            result = gssapi.raw.acquire_cred_with_password(
                name, self.ad_config.password.get_secret_value().encode(), usage="initiate"
            )
        except gssapi.exceptions.GSSError as e:
            raise KerberosLoginError(
                f"Kerberos login for {principal} failed: {redact(str(e))}"
            ) from e
        # Raw credentials on purpose: wrapping them in gssapi.Credentials hands the handle to
        # the wrapper, which releases it when dropped.
        return result.creds

    def _kerberos_bind(self, server: Server, credentials: Any) -> Connection:
        """Open ``server`` and bind with Kerberos (SASL GSSAPI) using ``credentials``.

        The service ticket must name the DC itself. Behind a load balancer the server name
        is not that DC, so the rootDSE of this same connection says which DC it reached.
        """
        connection = Connection(
            server,
            authentication=ldap3.SASL,
            sasl_mechanism=ldap3.KERBEROS,
            receive_timeout=self.ad_config.receive_timeout,
            check_names=not self.ad_config.skip_schema,
            raise_exceptions=True,
        )
        connection.open()
        connection.search("", "(objectClass=*)", BASE, attributes=["dnsHostName"])
        target = str(connection.entries[0].dnsHostName) if connection.entries else ""
        connection.sasl_credentials = (target or server.host, None, credentials)
        connection.bind()
        return connection

    def is_secure_channel(self) -> bool:
        """True only if the live connection is LDAPS (or completed StartTLS) AND the server
        certificate is validated (``security.validate_certificate``): a password must not
        travel over a TLS channel whose peer is unauthenticated.

        Connection errors propagate: callers must treat a failure here as a failed
        pre-flight and never assume the channel is secure.
        """
        connection = self.connect()
        if not self.security_config.validate_certificate:
            return False
        if getattr(connection.server, "ssl", False):
            return True
        return bool(getattr(connection, "tls_started", False))

    def disconnect(self) -> None:
        """Disconnect from LDAP server."""
        with self._lock:
            if self._connection:
                try:
                    self._connection.unbind()
                    logger.info("Disconnected from LDAP server")
                except Exception as e:
                    logger.warning(f"Error during disconnect: {e}")
                finally:
                    self._connection = None

    def _discard_lost_connection(self, connection: Connection, error: Exception) -> None:
        """Forget ``connection`` after a transport error so the next call opens a new one.

        ldap3 keeps a connection ``bound`` after a failed send (``Broken pipe``,
        ``SSL: BAD_LENGTH``), so ``connect()`` would otherwise keep returning the dead socket
        until the server is restarted.
        """
        if not isinstance(error, LDAPCommunicationError):
            return
        with self._lock:
            if self._connection is connection:
                self._connection = None
        try:
            connection.unbind()
        except Exception as e:
            logger.debug(f"Ignoring unbind error on a lost connection: {e}")

    def _read_with_reconnect(self, operation: Callable[[Connection], _T]) -> _T:
        """Run a read-only ``operation``; if the cached connection was lost (idle timeout
        on a load balancer, laptop sleep, network change), retry it once on a new connection.

        Writes never go through here: a write whose reply was lost may already be applied.
        """
        connection = self.connect()
        try:
            return operation(connection)
        except LDAPCommunicationError as e:
            self._discard_lost_connection(connection, e)
            logger.warning(f"LDAP connection lost ({redact(str(e))}); retrying on a new connection")
        connection = self.connect()
        try:
            return operation(connection)
        except LDAPCommunicationError as e:
            self._discard_lost_connection(connection, e)
            raise

    def _normalize_attributes(self, raw_attributes: Dict[str, Any]) -> Dict[str, List[Any]]:
        """Normalize LDAP attribute values into list-based structure."""
        normalized: Dict[str, List[Any]] = {}

        for attr_name, value in raw_attributes.items():
            if value is None:
                normalized[attr_name] = []
            elif isinstance(value, (list, tuple, set)):
                normalized[attr_name] = [self._coerce_attribute_value(v) for v in value]
            else:
                normalized[attr_name] = [self._coerce_attribute_value(value)]

        return normalized

    @staticmethod
    def _coerce_attribute_value(value: Any) -> Any:
        """Ensure attribute values are safe for JSON serialization."""
        if isinstance(value, bytes):
            return base64.b64encode(value).decode("ascii")
        return value

    @staticmethod
    def _normalize_scope(
        search_scope: Union[Literal["BASE", "LEVEL", "SUBTREE"], int],
    ) -> Literal["BASE", "LEVEL", "SUBTREE"]:
        """Return the ldap3 scope constant, rejecting bools and unknown values."""
        if isinstance(search_scope, bool):
            raise ValueError(f"Invalid search_scope: {search_scope!r}")
        if isinstance(search_scope, int):
            if search_scope not in _SCOPE_BY_INT:
                raise ValueError(f"Invalid search_scope: {search_scope!r} (expected 0, 1 or 2)")
            return _SCOPE_BY_INT[search_scope]
        if search_scope not in (BASE, LEVEL, SUBTREE):
            raise ValueError(f"Invalid search_scope: {search_scope!r}")
        return search_scope

    def search(
        self,
        search_base: str,
        search_filter: str,
        attributes: Union[List[str], str] = ALL_ATTRIBUTES,
        search_scope: Union[Literal["BASE", "LEVEL", "SUBTREE"], int] = SUBTREE,
        size_limit: int = 0,
        time_limit: int = 0,
    ) -> List[Dict[str, Any]]:
        """
        Perform LDAP search operation.

        Args:
            search_base: Base DN for search
            search_filter: LDAP filter string
            attributes: Attributes to retrieve
            search_scope: Search scope (SUBTREE, LEVEL, BASE) or the ldap3 integer
                equivalents 0/1/2 (BASE/LEVEL/SUBTREE), which are normalised to the constants
            size_limit: Maximum number of results (0 = no limit)
            time_limit: Server-side time limit in seconds per request (0 = server default)

        Returns:
            List of LDAP entries as dictionaries

        Raises:
            LDAPException: If search fails
        """
        scope = self._normalize_scope(search_scope)
        return self._read_with_reconnect(
            lambda connection: self._paged_search(
                connection, search_base, search_filter, attributes, scope, size_limit, time_limit
            )
        )

    def _paged_search(
        self,
        connection: Connection,
        search_base: str,
        search_filter: str,
        attributes: Union[List[str], str],
        scope: Literal["BASE", "LEVEL", "SUBTREE"],
        size_limit: int,
        time_limit: int,
    ) -> List[Dict[str, Any]]:
        """One paged search on ``connection``; see ``search``."""
        try:
            logger.debug(f"Searching: base={search_base}, filter={search_filter}")

            # Perform paged search for large result sets
            paged_size = (
                min(self.performance_config.page_size, size_limit)
                if size_limit > 0
                else self.performance_config.page_size
            )

            extra_kwargs: Dict[str, Any] = {"time_limit": time_limit} if time_limit > 0 else {}

            entries = []
            cookie = None

            while True:
                try:
                    success = connection.search(
                        search_base=search_base,
                        search_filter=search_filter,
                        search_scope=scope,
                        attributes=attributes,
                        paged_size=paged_size,
                        paged_cookie=cookie,
                        **extra_kwargs,
                    )
                except LDAPNoSuchObjectResult:
                    if scope == BASE:
                        # A BASE probe of a missing entry means "does not exist".
                        break
                    raise

                if not success:
                    if connection.result and connection.result.get("result") == 0:
                        break  # search succeeded but returned no entries (or empty last page)
                    logger.error(f"Search failed: {connection.result}")
                    raise LDAPException(f"Search failed: {connection.result}")

                # Add entries to results
                for entry in connection.entries:
                    raw_attributes = entry.entry_attributes_as_dict
                    normalized_attributes = self._normalize_attributes(raw_attributes)

                    entry_dict = {
                        "dn": entry.entry_dn,
                        "attributes": (
                            _CIDict(normalized_attributes)
                            if self.ad_config.skip_schema
                            else normalized_attributes
                        ),
                    }

                    entries.append(entry_dict)

                    # Check size limit
                    if size_limit > 0 and len(entries) >= size_limit:
                        logger.debug(f"Size limit reached: {size_limit}")
                        return entries[:size_limit]

                # Check for more pages
                cookie = (
                    connection.result.get("controls", {})
                    .get("1.2.840.113556.1.4.319", {})
                    .get("value", {})
                    .get("cookie")
                )
                if not cookie:
                    break

            logger.debug(f"Search returned {len(entries)} entries")
            return entries

        except Exception as e:
            logger.error(f"Search error: {e}")
            raise

    def add(self, dn: str, attributes: Dict[str, Any]) -> bool:
        """
        Add LDAP entry.

        Args:
            dn: Distinguished name of new entry
            attributes: Entry attributes

        Returns:
            True if successful

        Raises:
            LDAPException: If operation fails
        """
        connection = self.connect()

        try:
            logger.debug(f"Adding entry: {dn}")

            success = connection.add(dn, attributes=attributes)

            if success:
                logger.info(f"Successfully added entry: {dn}")
                return True
            else:
                logger.error(f"Failed to add entry {dn}: {connection.result}")
                raise LDAPException(f"Add operation failed: {connection.result}")

        except Exception as e:
            logger.error(f"Add error for {dn}: {e}")
            self._discard_lost_connection(connection, e)
            raise

    def modify(self, dn: str, changes: Dict[str, Any]) -> bool:
        """
        Modify LDAP entry.

        Args:
            dn: Distinguished name of entry to modify
            changes: Dictionary of changes to apply

        Returns:
            True if successful

        Raises:
            LDAPException: If operation fails
        """
        connection = self.connect()

        try:
            logger.debug(f"Modifying entry: {dn}")

            success = connection.modify(dn, changes)

            if success:
                logger.info(f"Successfully modified entry: {dn}")
                return True
            else:
                logger.error(f"Failed to modify entry {dn}: {connection.result}")
                raise LDAPException(f"Modify operation failed: {connection.result}")

        except Exception as e:
            logger.error(f"Modify error for {dn}: {e}")
            self._discard_lost_connection(connection, e)
            raise

    def delete(self, dn: str) -> bool:
        """
        Delete LDAP entry.

        Args:
            dn: Distinguished name of entry to delete

        Returns:
            True if successful

        Raises:
            LDAPException: If operation fails
        """
        connection = self.connect()

        try:
            logger.debug(f"Deleting entry: {dn}")

            success = connection.delete(dn)

            if success:
                logger.info(f"Successfully deleted entry: {dn}")
                return True
            else:
                logger.error(f"Failed to delete entry {dn}: {connection.result}")
                raise LDAPException(f"Delete operation failed: {connection.result}")

        except Exception as e:
            logger.error(f"Delete error for {dn}: {e}")
            self._discard_lost_connection(connection, e)
            raise

    def move(self, dn: str, new_parent: str) -> bool:
        """
        Move LDAP entry to new parent.

        Args:
            dn: Distinguished name of entry to move
            new_parent: New parent DN

        Returns:
            True if successful

        Raises:
            LDAPException: If operation fails
        """
        connection = self.connect()

        try:
            logger.debug(f"Moving entry {dn} to {new_parent}")

            # ldap3 requires the relative DN (first RDN of the entry) as a positional argument
            # Multi-valued RDNs (a=1+b=2) come back as separate components; keep them all.
            relative_dn = "+".join(safe_rdn(dn, decompose=False))
            success = connection.modify_dn(dn, relative_dn, new_superior=new_parent)

            if success:
                logger.info(f"Successfully moved entry {dn} to {new_parent}")
                return True
            else:
                logger.error(f"Failed to move entry {dn}: {connection.result}")
                raise LDAPException(f"Move operation failed: {connection.result}")

        except Exception as e:
            logger.error(f"Move error for {dn}: {e}")
            self._discard_lost_connection(connection, e)
            raise

    def test_connection(self) -> Dict[str, Any]:
        """
        Test LDAP connection and return server information.

        Returns:
            Dictionary with connection test results
        """

        def probe(connection: Connection) -> Tuple[Connection, Optional[Exception]]:
            try:
                connection.search(
                    search_base=self.ad_config.base_dn,
                    search_filter="(objectClass=*)",
                    search_scope=ldap3.BASE,
                    attributes=["namingContexts"],
                )
            except LDAPCommunicationError:
                raise
            except Exception as e:
                return connection, e
            return connection, None

        try:
            # A connection that died while idle is replaced, not reported as a failure.
            connection, search_error = self._read_with_reconnect(probe)

            server_info = {
                "connected": True,
                "server": connection.server.host,
                "port": connection.server.port,
                "ssl": connection.server.ssl,
                "bound": connection.bound,
                "user": (
                    self.ad_config.kerberos_principal()
                    if self.ad_config.auth == "kerberos"
                    else connection.user
                ),
            }

            server_info["search_test"] = search_error is None
            if search_error is not None:
                server_info["search_error"] = redact(str(search_error))

            logger.info("Connection test successful")
            return server_info

        except Exception as e:
            logger.error(f"Connection test failed: {e}")
            return {"connected": False, "error": redact(str(e))}

    def __enter__(self) -> "LDAPManager":
        """Context manager entry."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit."""
        self.disconnect()
