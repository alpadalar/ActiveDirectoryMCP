"""Directory-level read tools: nested group membership and rootDSE."""

from typing import Any, Dict, List

import ldap3

from .. import validation
from ..core.logging import log_ldap_operation
from ..redaction import redact
from ..validation import ValidationError
from .base import BaseTool

# LDAP_MATCHING_RULE_IN_CHAIN: server-side transitive membership evaluation.
MATCHING_RULE_IN_CHAIN = "1.2.840.113556.1.4.1941"

# Fixed allow-list; the rootDSE tool takes no user input.
ROOTDSE_ATTRIBUTES = (
    "defaultNamingContext",
    "rootDomainNamingContext",
    "configurationNamingContext",
    "schemaNamingContext",
    "dnsHostName",
    "serverName",
    "ldapServiceName",
    "domainFunctionality",
    "forestFunctionality",
    "domainControllerFunctionality",
    "supportedLDAPVersion",
    "supportedSASLMechanisms",
    "currentTime",
    "isSynchronized",
    "isGlobalCatalogReady",
)

# Filter metacharacters are escaped by eq_filter (RFC 4515); only NUL and controls are refused.
_FORBIDDEN_NAME_CHARS = frozenset("\x00")
_MAX_NAME_LENGTH = 256

WEAK_TLS_VERSIONS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})

# The IN_CHAIN query is evaluated by the DC over the whole base DN. Bound the work even
# when security.max_list_results is 0 (unlimited) or larger than this ceiling.
HARD_MAX_RESULTS = 10000
SEARCH_TIME_LIMIT_SECONDS = 30


def _validate_group_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("group_name must be a non-empty string")
    if len(value) > _MAX_NAME_LENGTH:
        raise ValidationError("group_name is too long")
    if any(ch in _FORBIDDEN_NAME_CHARS or ord(ch) < 0x20 for ch in value):
        raise ValidationError("group_name contains characters that are not allowed")
    return value


def _json_safe(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(value).hex()
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


class DirectoryTools(BaseTool):
    """Read-only directory tools that span groups and the server's rootDSE."""

    def get_nested_group_members(self, group_name: str) -> List[Any]:
        """Return all direct and nested members of a group (single server-side chain query)."""
        try:
            name = _validate_group_name(group_name)
            base_dn = self._base_dn()
            group_filter = (
                f"(&(objectClass={self.ldap.ad_config.group_object_class})"
                f"{validation.eq_filter('sAMAccountName', name)})"
            )
            groups = self.ldap.search(
                search_base=base_dn,
                search_filter=group_filter,
                attributes=["sAMAccountName"],
            )
            if not groups:
                return self._format_response(
                    {
                        "success": False,
                        "error": f"Group '{name}' not found",
                        "group_name": name,
                    },
                    "get_nested_group_members",
                )

            if len(groups) > 1:
                self.logger.warning("get_nested_group_members: group name matched several entries")
                return self._format_response(
                    {
                        "success": False,
                        "error": f"Group name '{name}' is ambiguous: it matches several entries",
                        "group_name": name,
                    },
                    "get_nested_group_members",
                )

            group_dn = groups[0]["dn"]
            escaped_group_dn = validation.escape_filter_value(group_dn)
            # OID == MATCHING_RULE_IN_CHAIN, literal so the filter guard sees only escaped parts.
            chain_filter = f"(memberOf:1.2.840.113556.1.4.1941:={escaped_group_dn})"
            configured = int(self.ldap.security_config.max_list_results)
            limit = min(configured, HARD_MAX_RESULTS) if configured > 0 else HARD_MAX_RESULTS
            found = self.ldap.search(
                search_base=base_dn,
                search_filter=chain_filter,
                attributes=["sAMAccountName", "displayName", "objectClass"],
                size_limit=limit + 1,
                time_limit=SEARCH_TIME_LIMIT_SECONDS,
            )
            truncated = len(found) > limit
            entries = found[:limit]

            members = []
            for entry in entries:
                if not validation.is_dn_under(entry["dn"], base_dn):
                    continue
                attrs = entry["attributes"]
                classes = [str(c).lower() for c in self._get_attr_list(attrs, "objectClass")]
                if "group" in classes:
                    kind = "group"
                elif "computer" in classes:
                    kind = "computer"
                elif "user" in classes:
                    kind = "user"
                else:
                    kind = "other"
                members.append(
                    {
                        "dn": entry["dn"],
                        "sAMAccountName": self._get_attr_value(attrs, "sAMAccountName", ""),
                        "displayName": self._get_attr_value(attrs, "displayName", ""),
                        "type": kind,
                    }
                )

            log_ldap_operation(
                "get_nested_group_members", group_dn, True, f"Resolved {len(members)} members"
            )
            return self._format_response(
                {
                    "success": True,
                    "group_name": name,
                    "group_dn": group_dn,
                    "count": len(members),
                    "members": members,
                    **self._cap_metadata(truncated, limit),
                },
                "get_nested_group_members",
            )
        except ValidationError as exc:
            return self._validation_error_response(exc, "get_nested_group_members")
        except Exception as exc:
            return self._handle_ldap_error(exc, "get_nested_group_members")

    def get_rootdse_info(self) -> List[Any]:
        """Return an allow-listed subset of the server's rootDSE."""
        try:
            # Request "*": with a loaded schema ldap3 rejects the rootDSE names, which are
            # not schema attribute types. The reply is reduced to ROOTDSE_ATTRIBUTES below.
            entries = self.ldap.search(
                search_base="",
                search_filter="(objectClass=*)",
                attributes=[ldap3.ALL_ATTRIBUTES],
                search_scope=ldap3.BASE,
            )
            if not entries:
                return self._format_response(
                    {"success": False, "error": "rootDSE returned no data"},
                    "get_rootdse_info",
                )
            attrs = entries[0].get("attributes", {})
            folded = {str(key).lower(): val for key, val in attrs.items()}
            info: Dict[str, Any] = {}
            for attr in ROOTDSE_ATTRIBUTES:
                value = folded.get(attr.lower())
                if value is None or value == [] or value == "":
                    continue
                if isinstance(value, (list, tuple)) and len(value) == 1:
                    value = value[0]
                info[attr] = _json_safe(value)
            log_ldap_operation("get_rootdse_info", "", True, f"Read {len(info)} attributes")
            return self._format_response({"success": True, "rootdse": info}, "get_rootdse_info")
        except Exception as exc:
            return self._handle_ldap_error(exc, "get_rootdse_info")

    def get_tls_posture(self) -> List[Any]:
        """Report configured TLS settings and the live channel state (fixed allow-list)."""
        findings: List[Dict[str, str]] = []
        live: Dict[str, Any] = {"connected": False}
        try:
            security = self.ldap.security_config
            ad = self.ldap.ad_config
            configured = {
                "use_ssl": bool(ad.use_ssl),
                "ssl_port": ad.ssl_port,
                "enable_tls": bool(security.enable_tls),
                "validate_certificate": bool(security.validate_certificate),
                "ca_cert_file_set": bool(security.ca_cert_file),
                "require_secure_connection": bool(security.require_secure_connection),
            }
        except Exception as exc:
            return self._handle_ldap_error(exc, "get_tls_posture")
        try:
            # One attempt only: a passive check must not repeat failed binds (lockout risk).
            connection = self.ldap.connect(max_attempts=1)
            ssl_server = bool(getattr(connection.server, "ssl", False))
            starttls = bool(getattr(connection, "tls_started", False))
            channel = "ldaps" if ssl_server else "starttls" if starttls else "plaintext"
            live = {
                "connected": True,
                "channel": channel,
                "secure_channel": bool(self.ldap.is_secure_channel()),
            }
            sock = getattr(connection, "socket", None)
            version = getattr(sock, "version", None)
            cipher = getattr(sock, "cipher", None)
            if callable(version):
                value = version()
                if isinstance(value, str):
                    live["tls_version"] = value
                    if value in WEAK_TLS_VERSIONS:
                        findings.append(
                            {
                                "severity": "high",
                                "code": "weak_tls_version",
                                "message": f"The negotiated protocol {value} is deprecated",
                            }
                        )
            if callable(cipher):
                value = cipher()
                if isinstance(value, (tuple, list)) and value and isinstance(value[0], str):
                    live["cipher"] = value[0]
            if channel == "plaintext":
                findings.append(
                    {
                        "severity": "high",
                        "code": "plaintext_channel",
                        "message": "The LDAP connection is not encrypted (no LDAPS or StartTLS)",
                    }
                )
        except Exception as exc:
            # Fixed code only: ldap3/socket text can carry hosts, ports and bind DNs.
            self.logger.warning(
                "get_tls_posture: connect failed (%s): %s", type(exc).__name__, redact(str(exc))
            )
            live = {"connected": False, "error": "connect_failed"}
            findings.append(
                {
                    "severity": "high",
                    "code": "connection_failed",
                    "message": "Could not establish the LDAP connection to inspect the channel",
                }
            )
        if not configured["validate_certificate"]:
            findings.append(
                {
                    "severity": "high",
                    "code": "certificate_validation_disabled",
                    "message": "Server certificate validation is disabled",
                }
            )
        if not configured["enable_tls"]:
            findings.append(
                {
                    "severity": "medium",
                    "code": "tls_disabled",
                    "message": "security.enable_tls is false",
                }
            )
        if not configured["require_secure_connection"]:
            findings.append(
                {
                    "severity": "medium",
                    "code": "secure_connection_not_required",
                    "message": "security.require_secure_connection is false",
                }
            )
        return self._format_response(
            {
                "success": True,
                "configured": configured,
                "live": live,
                "findings": findings,
            },
            "get_tls_posture",
        )

    def get_schema_info(self) -> Dict[str, Any]:
        return {
            "operations": ["get_nested_group_members", "get_rootdse_info", "get_tls_posture"],
            "rootdse_attributes": list(ROOTDSE_ATTRIBUTES),
            "matching_rule_in_chain": MATCHING_RULE_IN_CHAIN,
        }
