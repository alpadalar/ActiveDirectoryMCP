"""Unit tests for LDAPManager on the patched ldap3 seam (no network).

Fidelity limit: a MagicMock ``connection.result`` does not emulate real paged-search control
encoding, so these tests assert only the application's own cookie handling.
"""

from unittest.mock import MagicMock, patch

import pytest
from ldap3.core.exceptions import (
    LDAPBindError,
    LDAPException,
    LDAPSocketOpenError,
    LDAPSocketSendError,
)

from active_directory_mcp.config.models import PerformanceConfig, SecurityConfig
from active_directory_mcp.core import ldap_manager as lm
from active_directory_mcp.core.ldap_manager import LDAPManager, _CIDict

PAGED = "1.2.840.113556.1.4.319"


@pytest.fixture
def perf():
    return PerformanceConfig(max_retries=3, retry_delay=0.01, page_size=2)


@pytest.fixture
def make_manager(ad_settings, perf, ldap3_seam):
    server_cls, _ = ldap3_seam
    server_cls.side_effect = lambda url, **kw: MagicMock(host=url, port=636, url=url, kw=kw)

    def _make(security=None, ad=None):
        return LDAPManager(ad or ad_settings, security or SecurityConfig(enable_tls=False), perf)

    return _make


@pytest.fixture
def manager(make_manager):
    return make_manager()


def _entry(dn, **attrs):
    e = MagicMock()
    e.entry_dn = dn
    e.entry_attributes_as_dict = attrs
    return e


def _page(conn, entries, cookie=None):
    conn.entries = entries
    conn.result = {"controls": {PAGED: {"value": {"cookie": cookie}}}} if cookie else {"result": 0}


class TestServerPool:
    def test_primary_only(self, manager, ldap3_seam):
        assert len(manager._server_pool) == 1
        assert manager._server_pool[0].url == "ldaps://dc.test.local"

    def test_pool_extras(self, make_manager, ad_settings):
        ad = ad_settings.model_copy(update={"server_pool": ["ldaps://dc2", "ldaps://dc3"]})
        m = make_manager(ad=ad)
        assert [s.url for s in m._server_pool] == [
            "ldaps://dc.test.local",
            "ldaps://dc2",
            "ldaps://dc3",
        ]

    def test_no_tls_object_when_disabled(self, manager):
        assert manager._server_pool[0].kw["tls"] is None

    def test_tls_configured_when_enabled(self, make_manager):
        with patch.object(lm.ldap3, "Tls") as tls:
            m = make_manager(SecurityConfig(enable_tls=True, validate_certificate=False))
        tls.assert_called_once()
        assert m._server_pool[0].kw["tls"] is tls.return_value


class TestTlsTrust:
    def _tls_kwargs(self, make_manager, security):
        with patch.object(lm.ldap3, "Tls") as tls:
            make_manager(security)
        tls.assert_called_once()
        return tls.call_args.kwargs

    def test_certifi_bundle_is_the_default(self, make_manager):
        import ssl

        import certifi

        kwargs = self._tls_kwargs(make_manager, SecurityConfig(enable_tls=True))
        assert kwargs["validate"] == ssl.CERT_REQUIRED
        assert kwargs["ca_certs_file"] == certifi.where()

    def test_default_keeps_the_system_store_alongside_certifi(self, make_manager, monkeypatch):
        import ssl

        paths = ssl.get_default_verify_paths()
        fake = paths._replace(cafile=__file__, capath=None)
        monkeypatch.setattr(lm.ssl, "get_default_verify_paths", lambda: fake)
        kwargs = self._tls_kwargs(make_manager, SecurityConfig(enable_tls=True))
        assert kwargs["ca_certs_data"] == open(__file__, encoding="ascii", errors="ignore").read()

    def test_configured_ca_file_takes_precedence(self, make_manager, tmp_path):
        ca = tmp_path / "corp-ca.pem"
        ca.write_text("placeholder", encoding="ascii")
        kwargs = self._tls_kwargs(
            make_manager, SecurityConfig(enable_tls=True, ca_cert_file=str(ca))
        )
        assert kwargs["ca_certs_file"] == str(ca)
        assert "ca_certs_data" not in kwargs and "ca_certs_path" not in kwargs

    def test_without_certifi_openssl_defaults_apply(self, make_manager, monkeypatch):
        import sys

        monkeypatch.setitem(sys.modules, "certifi", None)  # import raises ImportError
        kwargs = self._tls_kwargs(make_manager, SecurityConfig(enable_tls=True))
        assert set(kwargs) == {"validate"}


class TestConnect:
    def test_success_and_reuse(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        first = manager.connect()
        assert first is conn_cls.return_value
        first.bound = True
        assert manager.connect() is first
        assert conn_cls.call_count == 1

    def test_password_unwrapped_only_at_connection(self, manager, ldap3_seam, ad_settings):
        _, conn_cls = ldap3_seam
        manager.connect()
        assert conn_cls.call_args.kwargs["password"] == "dummy-password"
        assert "dummy-password" not in repr(manager.ad_config)

    def test_failover_to_second_server(self, make_manager, ldap3_seam, ad_settings):
        _, conn_cls = ldap3_seam
        good = MagicMock()
        conn_cls.side_effect = [LDAPSocketOpenError("dc1 down"), good]
        ad = ad_settings.model_copy(update={"server_pool": ["ldaps://dc2"]})
        m = make_manager(ad=ad)
        assert m.connect() is good
        hosts = [c.args[0].url for c in conn_cls.call_args_list]
        assert hosts == ["ldaps://dc.test.local", "ldaps://dc2"]

    def test_fails_after_max_retries(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.side_effect = LDAPBindError("bad creds")
        with patch.object(lm.time, "sleep") as sleep:
            with pytest.raises(LDAPException, match="after 3 attempts"):
                manager.connect()
        assert conn_cls.call_count == 3
        assert sleep.call_count == 2  # no sleep after the final attempt

    def test_summary_keeps_the_first_real_cause(self, manager, ldap3_seam):
        server_cls, conn_cls = ldap3_seam
        conn_cls.side_effect = [
            LDAPSocketOpenError("[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer"),
            LDAPSocketOpenError("invalid server address"),
            LDAPSocketOpenError("invalid server address"),
        ]
        built_before = server_cls.call_count
        with patch.object(lm.time, "sleep"):
            with pytest.raises(LDAPException) as exc:
                manager.connect()
        message = str(exc.value)
        assert "First error: [SSL: CERTIFICATE_VERIFY_FAILED]" in message
        assert "Last error: invalid server address" in message
        # every attempt runs on fresh Server objects, not the one ldap3 marked unusable
        assert server_cls.call_count - built_before == 3

    def test_repeated_identical_error_is_reported_once(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.side_effect = LDAPBindError("bad creds")
        with patch.object(lm.time, "sleep"):
            with pytest.raises(LDAPException) as exc:
                manager.connect()
        assert "First error" not in str(exc.value)
        assert str(exc.value).endswith("Last error: bad creds")

    def test_unexpected_error_is_retried_then_wrapped(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.side_effect = RuntimeError("weird")
        with patch.object(lm.time, "sleep"):
            with pytest.raises(LDAPException, match="weird"):
                manager.connect()
        assert conn_cls.call_count == 3

    def test_unbound_result_counts_as_failure(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.return_value.bind.return_value = False
        with patch.object(lm.time, "sleep"):
            with pytest.raises(LDAPException):
                manager.connect()


class TestSearch:
    def test_single_page(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = True
        _page(conn, [_entry("CN=a", sAMAccountName="a", mail=["x@y", "z@y"])])
        result = manager.search("DC=test,DC=local", "(cn=a)", attributes=["sAMAccountName"])
        assert result == [
            {"dn": "CN=a", "attributes": {"sAMAccountName": ["a"], "mail": ["x@y", "z@y"]}}
        ]
        assert conn.search.call_count == 1

    def test_multi_page_follows_cookie(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = True
        pages = iter(
            [
                ([_entry("CN=1"), _entry("CN=2")], b"c1"),
                ([_entry("CN=3")], None),
            ]
        )

        def side_effect(**kwargs):
            entries, cookie = next(pages)
            _page(conn, entries, cookie)
            return True

        conn.search.side_effect = side_effect
        result = manager.search("DC=test,DC=local", "(cn=*)")
        assert [e["dn"] for e in result] == ["CN=1", "CN=2", "CN=3"]
        cookies = [c.kwargs["paged_cookie"] for c in conn.search.call_args_list]
        assert cookies == [None, b"c1"]
        assert conn.search.call_args.kwargs["paged_size"] == 2

    def test_size_limit_returns_early(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = True
        _page(conn, [_entry("CN=1"), _entry("CN=2")], b"more")
        result = manager.search("DC=test,DC=local", "(cn=*)", size_limit=1)
        assert [e["dn"] for e in result] == ["CN=1"]
        assert conn.search.call_count == 1
        assert conn.search.call_args.kwargs["paged_size"] == 1

    def test_time_limit_is_forwarded_only_when_set(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = True
        _page(conn, [_entry("CN=1")], None)
        manager.search("DC=test,DC=local", "(cn=*)")
        assert "time_limit" not in conn.search.call_args.kwargs
        manager.search("DC=test,DC=local", "(cn=*)", time_limit=7)
        assert conn.search.call_args.kwargs["time_limit"] == 7

    def test_failed_search_raises(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = False
        conn.result = {"result": 32, "description": "noSuchObject"}
        with pytest.raises(LDAPException, match="Search failed"):
            manager.search("DC=x", "(cn=*)")

    def test_skip_schema_empty_result_is_not_an_error(self, manager, ldap3_seam, monkeypatch):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = False
        conn.result = {"result": 0}
        monkeypatch.setattr(manager.ad_config, "skip_schema", True)
        assert manager.search("DC=x", "(cn=*)") == []

    def test_skip_schema_nonzero_result_still_raises(self, manager, ldap3_seam, monkeypatch):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = False
        conn.result = {"result": 50}
        monkeypatch.setattr(manager.ad_config, "skip_schema", True)
        with pytest.raises(LDAPException):
            manager.search("DC=x", "(cn=*)")

    def test_skip_schema_attributes_are_case_insensitive(self, manager, ldap3_seam, monkeypatch):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = True
        _page(conn, [_entry("CN=a", samaccountname="a")])
        monkeypatch.setattr(manager.ad_config, "skip_schema", True)
        attrs = manager.search("DC=x", "(cn=*)")[0]["attributes"]
        assert isinstance(attrs, _CIDict)
        assert attrs["sAMAccountName"] == ["a"]

    def test_bytes_values_are_base64(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.search.return_value = True
        _page(conn, [_entry("CN=a", objectGUID=b"\x01\x02")])
        assert manager.search("DC=x", "(cn=*)")[0]["attributes"]["objectGUID"] == ["AQI="]

    def test_connection_exception_propagates(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.return_value.search.side_effect = LDAPSocketOpenError("reset")
        with pytest.raises(LDAPSocketOpenError):
            manager.search("DC=x", "(cn=*)")


class TestHelpers:
    def test_coerce_attribute_value(self):
        assert LDAPManager._coerce_attribute_value(b"\xff") == "/w=="
        assert LDAPManager._coerce_attribute_value("s") == "s"
        assert LDAPManager._coerce_attribute_value(5) == 5

    def test_normalize_attributes(self, manager):
        out = manager._normalize_attributes({"a": None, "b": "x", "c": ("y", b"z"), "d": {"q"}})
        assert out == {"a": [], "b": ["x"], "c": ["y", "eg=="], "d": ["q"]}

    def test_cidict(self):
        d = _CIDict({"sAMAccountName": [1]})
        assert d["samaccountname"] == [1]
        assert "SAMACCOUNTNAME" in d
        assert d.get("missing", "dflt") == "dflt"
        assert d.get("SamAccountName") == [1]
        assert 5 not in d


class TestWriteOperations:
    @pytest.mark.parametrize(
        "method,args,conn_method",
        [
            ("add", ("CN=a", {"cn": "a"}), "add"),
            ("modify", ("CN=a", {"cn": []}), "modify"),
            ("delete", ("CN=a",), "delete"),
            ("move", ("CN=a", "OU=b"), "modify_dn"),
        ],
    )
    def test_success_and_failure(self, manager, ldap3_seam, method, args, conn_method):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        getattr(conn, conn_method).return_value = True
        assert getattr(manager, method)(*args) is True
        getattr(conn, conn_method).assert_called_once()

        getattr(conn, conn_method).return_value = False
        conn.result = {"result": 50}
        with pytest.raises(LDAPException, match="operation failed"):
            getattr(manager, method)(*args)

    def test_move_passes_new_superior(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        manager.move("CN=a,OU=x", "OU=y")
        conn_cls.return_value.modify_dn.assert_called_once_with(
            "CN=a,OU=x", "CN=a", new_superior="OU=y"
        )

    def test_move_keeps_escaped_comma_in_relative_dn(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        manager.move("CN=a\\,b,OU=x", "OU=y")
        conn_cls.return_value.modify_dn.assert_called_once_with(
            "CN=a\\,b,OU=x", "CN=a\\,b", new_superior="OU=y"
        )

    @pytest.mark.parametrize("scope", [True, False, 3, -1, "ONE", "base"])
    def test_search_rejects_invalid_scope_before_connecting(self, manager, ldap3_seam, scope):
        _, conn_cls = ldap3_seam
        with pytest.raises(ValueError, match="search_scope"):
            manager.search("DC=x", "(objectClass=*)", search_scope=scope)
        conn_cls.return_value.search.assert_not_called()

    def test_move_keeps_all_components_of_multivalued_rdn(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        manager.move("CN=a+SN=b,OU=x", "OU=y")
        conn_cls.return_value.modify_dn.assert_called_once_with(
            "CN=a+SN=b,OU=x", "CN=a+SN=b", new_superior="OU=y"
        )

    @pytest.mark.parametrize(
        "method,args",
        [
            ("add", ("CN=a", {})),
            ("modify", ("CN=a", {})),
            ("delete", ("CN=a",)),
            ("move", ("CN=a", "OU=b")),
        ],
    )
    def test_connection_exception_propagates(self, manager, ldap3_seam, method, args):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        for name in ("add", "modify", "delete", "modify_dn"):
            getattr(conn, name).side_effect = LDAPSocketOpenError("reset")
        with pytest.raises(LDAPSocketOpenError):
            getattr(manager, method)(*args)


class TestLifecycle:
    def test_disconnect_idempotent(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        manager.disconnect()  # never connected: no-op
        manager.connect()
        manager.disconnect()
        manager.disconnect()
        conn_cls.return_value.unbind.assert_called_once()
        assert manager._connection is None

    def test_disconnect_swallows_unbind_error(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.return_value.unbind.side_effect = LDAPException("x")
        manager.connect()
        manager.disconnect()
        assert manager._connection is None

    def test_context_manager_disconnects(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        with manager as m:
            m.connect()
        conn_cls.return_value.unbind.assert_called_once()

    def test_test_connection_success(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        conn.server.host, conn.server.port, conn.server.ssl = "dc", 636, True
        conn.bound, conn.user = True, "CN=svc"
        info = manager.test_connection()
        assert info == {
            "connected": True,
            "server": "dc",
            "port": 636,
            "ssl": True,
            "bound": True,
            "user": "CN=svc",
            "search_test": True,
        }

    def test_test_connection_search_failure_is_reported(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.return_value.search.side_effect = LDAPException("no rights")
        info = manager.test_connection()
        assert info["connected"] is True
        assert info["search_test"] is False
        assert "no rights" in info["search_error"]

    def test_test_connection_failure(self, manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        conn_cls.side_effect = LDAPSocketOpenError("unreachable")
        with patch.object(lm.time, "sleep"):
            info = manager.test_connection()
        assert info["connected"] is False
        assert "unreachable" in info["error"]


class TestSecureChannel:
    def _conn(self, ldap3_seam, ssl, tls_started=False):
        conn = ldap3_seam[1].return_value
        conn.bind.return_value = True
        conn.bound = True
        conn.server.ssl = ssl
        conn.tls_started = tls_started
        return conn

    def test_ldaps_is_secure(self, manager, ldap3_seam):
        self._conn(ldap3_seam, ssl=True)
        assert manager.is_secure_channel() is True

    def test_plain_ldap_is_not_secure(self, manager, ldap3_seam):
        self._conn(ldap3_seam, ssl=False)
        assert manager.is_secure_channel() is False

    def test_ldaps_without_certificate_validation_is_not_secure(self, make_manager, ldap3_seam):
        manager = make_manager(SecurityConfig(enable_tls=True, validate_certificate=False))
        self._conn(ldap3_seam, ssl=True)
        assert manager.is_secure_channel() is False

    def test_starttls_is_secure(self, manager, ldap3_seam):
        self._conn(ldap3_seam, ssl=False, tls_started=True)
        assert manager.is_secure_channel() is True

    def test_connect_failure_propagates(self, manager, ldap3_seam):
        ldap3_seam[1].side_effect = LDAPSocketOpenError("down")
        with pytest.raises(LDAPException):
            manager.is_secure_channel()


class TestLostConnection:
    """A cached connection that died while idle (Broken pipe, SSL: BAD_LENGTH) is replaced."""

    @staticmethod
    def _connections(ldap3_seam, count=2):
        conns = [MagicMock(name=f"conn{i}") for i in range(count)]
        for conn in conns:
            conn.bind.return_value = True
            conn.bound = True
        ldap3_seam[1].side_effect = conns
        return conns

    def test_search_retries_once_on_a_new_connection(self, manager, ldap3_seam):
        dead, fresh = self._connections(ldap3_seam)
        manager.connect()
        dead.search.side_effect = LDAPSocketSendError("socket sending error[Errno 32] Broken pipe")
        fresh.search.return_value = True
        _page(fresh, [_entry("CN=a", cn="a")])

        assert manager.search("DC=x", "(cn=a)") == [{"dn": "CN=a", "attributes": {"cn": ["a"]}}]
        dead.unbind.assert_called_once()
        assert manager._connection is fresh

    def test_search_lost_twice_raises_and_forgets_the_connection(self, manager, ldap3_seam):
        conns = self._connections(ldap3_seam, count=3)
        for conn in conns:
            conn.search.side_effect = LDAPSocketSendError("SSL: BAD_LENGTH")
        with pytest.raises(LDAPSocketSendError):
            manager.search("DC=x", "(cn=*)")
        assert manager._connection is None
        manager.connect()
        assert manager._connection is conns[2]

    @pytest.mark.parametrize(
        "method,args,conn_method",
        [
            ("add", ("CN=a", {"cn": "a"}), "add"),
            ("modify", ("CN=a", {"cn": []}), "modify"),
            ("delete", ("CN=a",), "delete"),
            ("move", ("CN=a", "OU=b"), "modify_dn"),
        ],
    )
    def test_write_is_not_retried_but_the_next_call_reconnects(
        self, manager, ldap3_seam, method, args, conn_method
    ):
        dead, fresh = self._connections(ldap3_seam)
        getattr(dead, conn_method).side_effect = LDAPSocketSendError("Broken pipe")
        with pytest.raises(LDAPSocketSendError):
            getattr(manager, method)(*args)
        getattr(dead, conn_method).assert_called_once()
        assert manager.connect() is fresh

    def test_ldap_result_error_keeps_the_connection(self, manager, ldap3_seam):
        (conn,) = self._connections(ldap3_seam, count=1)
        conn.delete.side_effect = LDAPException("insufficient access")
        with pytest.raises(LDAPException):
            manager.delete("CN=a")
        assert manager._connection is conn
        conn.unbind.assert_not_called()

    def test_connection_is_reused_while_recently_used(self, manager, ldap3_seam):
        first, _ = self._connections(ldap3_seam)
        with patch.object(lm.time, "monotonic", side_effect=[1000.0, 1299.0, 1299.0]):
            manager.connect()
            assert manager.connect() is first
        first.unbind.assert_not_called()

    def test_idle_connection_is_replaced_before_use(self, manager, ldap3_seam):
        stale, fresh = self._connections(ldap3_seam)
        with patch.object(lm.time, "monotonic", side_effect=[1000.0, 1300.0, 1300.0]):
            manager.connect()
            assert manager.connect() is fresh
        stale.unbind.assert_called_once()

    def test_idle_replacement_ignores_unbind_errors(self, manager, ldap3_seam):
        stale, fresh = self._connections(ldap3_seam)
        stale.unbind.side_effect = LDAPSocketSendError("Broken pipe")
        with patch.object(lm.time, "monotonic", side_effect=[1000.0, 2000.0, 2000.0]):
            manager.connect()
            assert manager.connect() is fresh

    def test_test_connection_replaces_a_dead_connection(self, manager, ldap3_seam):
        dead, fresh = self._connections(ldap3_seam)
        manager.connect()
        dead.search.side_effect = LDAPSocketSendError("Broken pipe")
        info = manager.test_connection()
        assert info["connected"] is True
        assert info["search_test"] is True
        assert manager._connection is fresh


class _GSSError(Exception):
    pass


@pytest.fixture
def gssapi_fake():
    """A stand-in for the gssapi package; every password login returns new credentials."""
    fake = MagicMock()
    fake.exceptions.GSSError = _GSSError
    fake.raw.acquire_cred_with_password.side_effect = lambda name, pw, usage: MagicMock(
        creds=object()
    )
    with patch.object(lm, "_import_gssapi", return_value=fake):
        yield fake


@pytest.fixture
def kerberos_manager(make_manager, ad_settings, gssapi_fake):
    ad = ad_settings.model_copy(update={"auth": "kerberos", "bind_dn": "svc@TEST.LOCAL"})
    return make_manager(ad=ad)


def _rootdse(conn, host="DC07.test.local"):
    conn.entries = [MagicMock(dnsHostName=host)] if host else []


class TestKerberos:
    def test_binds_with_gssapi_to_the_dc_named_by_the_rootdse(
        self, kerberos_manager, ldap3_seam, gssapi_fake
    ):
        _, conn_cls = ldap3_seam
        conn = conn_cls.return_value
        _rootdse(conn)
        assert kerberos_manager.connect() is conn

        kwargs = conn_cls.call_args.kwargs
        assert kwargs["authentication"] == lm.ldap3.SASL
        assert kwargs["sasl_mechanism"] == lm.ldap3.KERBEROS
        # A user makes ldap3 look for a ticket cache instead of the credentials given.
        assert "user" not in kwargs and "password" not in kwargs
        conn.open.assert_called_once()
        assert conn.search.call_args.args[0] == ""
        creds = gssapi_fake.raw.acquire_cred_with_password.call_args
        assert creds.args[1] == b"dummy-password" and creds.kwargs == {"usage": "initiate"}
        gssapi_fake.Name.assert_called_once_with(
            "svc@TEST.LOCAL", gssapi_fake.NameType.kerberos_principal
        )
        target, authz, raw = conn.sasl_credentials
        assert (target, authz) == ("DC07.test.local", None)
        assert raw is not None
        conn.bind.assert_called_once()

    def test_target_falls_back_to_the_server_without_a_rootdse_name(
        self, kerberos_manager, ldap3_seam
    ):
        _, conn_cls = ldap3_seam
        _rootdse(conn_cls.return_value, host=None)
        kerberos_manager.connect()
        assert conn_cls.return_value.sasl_credentials[0] == "ldaps://dc.test.local"

    def test_each_bind_attempt_gets_its_own_credentials(
        self, kerberos_manager, ldap3_seam, gssapi_fake
    ):
        _, conn_cls = ldap3_seam
        broken, good = MagicMock(), MagicMock()
        broken.open.side_effect = LDAPSocketOpenError("dc down")
        _rootdse(good)
        conn_cls.side_effect = [broken, good]
        with patch.object(lm.time, "sleep"):
            assert kerberos_manager.connect() is good
        assert gssapi_fake.raw.acquire_cred_with_password.call_count == 2

    def test_refused_login_is_not_retried(self, kerberos_manager, ldap3_seam, gssapi_fake):
        _, conn_cls = ldap3_seam
        gssapi_fake.raw.acquire_cred_with_password.side_effect = _GSSError(
            "Preauthentication failed"
        )
        with patch.object(lm.time, "sleep") as sleep:
            with pytest.raises(lm.KerberosLoginError, match="svc@TEST.LOCAL failed") as exc:
                kerberos_manager.connect()
        assert "dummy-password" not in str(exc.value)
        assert gssapi_fake.raw.acquire_cred_with_password.call_count == 1
        conn_cls.assert_not_called()
        sleep.assert_not_called()

    def test_missing_password_is_refused(self, make_manager, ad_settings, gssapi_fake):
        ad = ad_settings.model_copy(update={"auth": "kerberos", "bind_dn": "svc", "password": None})
        with pytest.raises(lm.KerberosLoginError, match="needs the password of svc@TEST.LOCAL"):
            make_manager(ad=ad).connect()
        gssapi_fake.raw.acquire_cred_with_password.assert_not_called()

    def test_test_connection_reports_the_principal(self, kerberos_manager, ldap3_seam):
        _, conn_cls = ldap3_seam
        _rootdse(conn_cls.return_value)
        assert kerberos_manager.test_connection()["user"] == "svc@TEST.LOCAL"


class TestImportGssapi:
    def test_apple_gss_framework_build_is_refused(self):
        apple = MagicMock()
        del apple.raw.acquire_cred_from
        with (
            patch.object(lm.importlib, "import_module", return_value=apple),
            patch.object(lm.sys, "platform", "darwin"),
        ):
            with pytest.raises(LDAPException, match="GSS.framework"):
                lm._import_gssapi()

    def test_mit_build_is_accepted(self):
        mit = MagicMock()
        with (
            patch.object(lm.importlib, "import_module", return_value=mit),
            patch.object(lm.sys, "platform", "darwin"),
        ):
            assert lm._import_gssapi() is mit

    def test_missing_package_is_explained(self):
        with patch.object(lm.importlib, "import_module", side_effect=ImportError("gssapi")):
            with pytest.raises(LDAPException, match="needs the 'gssapi' package"):
                lm._import_gssapi()
