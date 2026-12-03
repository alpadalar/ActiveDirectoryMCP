"""Unit tests for OrganizationalUnitTools (mocked LDAP; no server needed)."""

import pytest

from tests.support.helpers import ldap_entry, parse_response

OU = "OU=Sales,DC=test,DC=local"
OU_CLASSES = ["top", "organizationalUnit"]


def _ou(dn=OU, **attrs):
    return ldap_entry(dn, objectClass=OU_CLASSES, name=dn.split(",")[0][3:], **attrs)


def _tree(mapping):
    """search side_effect: ONELEVEL listing of search_base comes from `mapping`; BASE
    existence checks (objectClass=organizationalUnit with scope BASE) succeed."""

    def search(search_base, search_filter, attributes=None, search_scope=2, **_):
        if search_scope == 1 and search_filter == "(objectClass=*)":
            return mapping.get(search_base, [])
        return [_ou(search_base)]

    return search


# ------------------------------------------------------------------- list_ous


def test_list_ous_success_sorted_with_levels_and_gplink(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [
        _ou(
            "OU=B,OU=A,DC=test,DC=local",
            description="child",
            gPLink="[LDAP://cn={ABC-123},cn=policies,cn=system,DC=test,DC=local;0]",
        ),
        _ou("OU=A,DC=test,DC=local", managedBy="CN=boss,DC=test,DC=local"),
    ]
    data = parse_response(ou_tools.list_ous())
    assert data["count"] == 2
    ous = data["organizational_units"]
    assert [o["name"] for o in ous] == ["A", "B"]
    assert [o["level"] for o in ous] == [1, 2]
    assert ous[0]["managedBy"] == "CN=boss,DC=test,DC=local"
    assert ous[1]["linkedGPOs"][0]["guid"] == "ABC-123"


def test_list_ous_parent_filter_and_nonrecursive(ou_tools, mock_ldap_manager):
    ou_tools.list_ous(parent_ou=OU, filter_criteria="(name=x*)", recursive=False)
    kwargs = mock_ldap_manager.search.call_args.kwargs
    assert kwargs["search_base"] == OU
    assert kwargs["search_filter"] == "(&(objectClass=organizationalUnit)(name=x*))"
    assert kwargs["search_scope"] == 1


def test_list_ous_failure(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = Exception("down")
    data = parse_response(ou_tools.list_ous())
    assert data["success"] is False


# --------------------------------------------------------------------- get_ou


def test_get_ou_success_with_counts(ou_tools, mock_ldap_manager):
    def search(search_base, search_filter, attributes=None, search_scope=2, **_):
        if search_filter == "(objectClass=*)":
            return [ldap_entry("CN=x," + OU), ldap_entry("OU=y," + OU)]
        return [_ou(search_base)]

    mock_ldap_manager.search.side_effect = search
    data = parse_response(ou_tools.get_ou(OU))
    assert data["dn"] == OU
    assert data["computed"]["child_objects_count"] == 2
    assert data["computed"]["level"] == 1


def test_get_ou_invalid_dn(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.get_ou("not a dn"))
    assert data["success"] is False
    assert "Invalid DN" in data["error"]
    mock_ldap_manager.search.assert_not_called()


def test_get_ou_not_found(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.get_ou(OU))
    assert data["success"] is False
    assert "not found" in data["error"]


def test_get_ou_failure(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = Exception("boom")
    assert parse_response(ou_tools.get_ou(OU))["success"] is False


# ------------------------------------------------------------------ create_ou


def test_create_ou_success(ou_tools, mock_ldap_manager):
    data = parse_response(
        ou_tools.create_ou("Ops", description="d", managed_by="CN=m,DC=test,DC=local")
    )
    assert data["success"] is True
    assert data["dn"] == "OU=Ops,DC=test,DC=local"
    dn, attrs = mock_ldap_manager.add.call_args.args
    assert dn == "OU=Ops,DC=test,DC=local"
    assert attrs["objectClass"] == OU_CLASSES
    assert attrs["description"] == "d"
    assert attrs["managedBy"] == "CN=m,DC=test,DC=local"


def test_create_ou_under_parent(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.create_ou("Sub", parent_ou=OU))
    assert data["dn"] == f"OU=Sub,{OU}"


def test_create_ou_already_exists(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [_ou("OU=Ops,DC=test,DC=local")]
    data = parse_response(ou_tools.create_ou("Ops"))
    assert data["success"] is False
    assert "already exists" in data["error"]
    mock_ldap_manager.add.assert_not_called()


def test_create_ou_add_returns_false_and_exception(ou_tools, mock_ldap_manager):
    mock_ldap_manager.add.return_value = False
    assert parse_response(ou_tools.create_ou("Ops"))["success"] is False
    mock_ldap_manager.add.side_effect = Exception("denied")
    data = parse_response(ou_tools.create_ou("Ops"))
    assert data["success"] is False
    assert "denied" in data["error"]


# ------------------------------------------------------------------ modify_ou


def test_modify_ou_success(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [_ou()]
    data = parse_response(ou_tools.modify_ou(OU, {"description": "x", "l": ["a"]}))
    assert data["success"] is True
    dn, mods = mock_ldap_manager.modify.call_args.args
    assert dn == OU
    assert mods["description"][0][1] == ["x"]
    assert mods["l"][0][1] == ["a"]


def test_modify_ou_invalid_not_found_failure(ou_tools, mock_ldap_manager):
    assert parse_response(ou_tools.modify_ou("bad", {"a": 1}))["success"] is False
    assert parse_response(ou_tools.modify_ou(OU, {"a": 1}))["success"] is False
    mock_ldap_manager.modify.assert_not_called()
    mock_ldap_manager.search.return_value = [_ou()]
    mock_ldap_manager.modify.side_effect = Exception("x")
    assert parse_response(ou_tools.modify_ou(OU, {"a": 1}))["success"] is False


# ------------------------------------------------------------------- delete_ou


def test_delete_ou_empty_without_force(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = _tree({})
    data = parse_response(ou_tools.delete_ou(OU))
    assert data["success"] is True
    mock_ldap_manager.delete.assert_called_once_with(OU)


def test_delete_ou_nonempty_without_force_refuses(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = _tree({OU: [ldap_entry("CN=u," + OU)]})
    data = parse_response(ou_tools.delete_ou(OU, force=False))
    assert data["success"] is False
    assert data["child_count"] == 1
    mock_ldap_manager.delete.assert_not_called()


def test_delete_ou_missing_returns_error(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.delete_ou(OU))
    assert data["success"] is False
    assert "not found" in data["error"]
    mock_ldap_manager.delete.assert_not_called()


def test_delete_ou_invalid_dn(ou_tools, mock_ldap_manager):
    assert parse_response(ou_tools.delete_ou("garbage"))["success"] is False
    mock_ldap_manager.delete.assert_not_called()


def test_delete_ou_delete_returns_false(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = _tree({})
    mock_ldap_manager.delete.return_value = False
    assert parse_response(ou_tools.delete_ou(OU))["success"] is False


def test_delete_ou_force_deletes_deepest_first_and_ou_last(ou_tools, mock_ldap_manager):
    sub = "OU=Sub," + OU
    leaf = "CN=leaf," + sub
    user = "CN=user," + OU
    mock_ldap_manager.search.side_effect = _tree(
        {
            OU: [_ou(sub), ldap_entry(user, objectClass=["top", "user"])],
            sub: [ldap_entry(leaf, objectClass=["top", "user"])],
        }
    )
    data = parse_response(ou_tools.delete_ou(OU, force=True))
    assert data["success"] is True
    assert data["forced"] is True
    order = [c.args[0] for c in mock_ldap_manager.delete.call_args_list]
    # current behavior: listing is walked in reverse; sub-OU contents go before the sub-OU
    assert order == [user, leaf, sub, OU]
    assert order.index(leaf) < order.index(sub) < order.index(OU)


def test_delete_ou_force_child_delete_failure_is_reported(ou_tools, mock_ldap_manager):
    bad = "CN=stuck," + OU
    mock_ldap_manager.search.side_effect = _tree(
        {OU: [ldap_entry(bad, objectClass=["top", "user"])]}
    )

    def delete(dn):
        if dn == bad:
            raise Exception("insufficient access")
        return True

    mock_ldap_manager.delete.side_effect = delete
    data = parse_response(ou_tools.delete_ou(OU, force=True))
    assert data["success"] is False
    assert bad in data["error"]
    # the OU itself must not be reported deleted nor attempted
    assert OU not in [c.args[0] for c in mock_ldap_manager.delete.call_args_list]


def test_delete_ou_force_child_listing_failure_is_reported(ou_tools, mock_ldap_manager):
    def search(search_base, search_filter, attributes=None, search_scope=2, **_):
        if search_filter == "(objectClass=*)":
            raise Exception("listing failed")
        return [_ou(search_base)]

    mock_ldap_manager.search.side_effect = search
    data = parse_response(ou_tools.delete_ou(OU, force=True))
    assert data["success"] is False
    mock_ldap_manager.delete.assert_not_called()


def test_delete_organizational_unit_alias(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = _tree({})
    assert parse_response(ou_tools.delete_organizational_unit(OU))["success"] is True


# --------------------------------------------------------------------- move_ou


def test_move_ou_success(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [_ou()]
    target = "OU=Archive,DC=test,DC=local"
    data = parse_response(ou_tools.move_ou(OU, target))
    assert data["success"] is True
    assert data["new_dn"] == f"OU=Sales,{target}"
    mock_ldap_manager.move.assert_called_once_with(OU, target)


def test_move_ou_invalid_missing_parent_failure(ou_tools, mock_ldap_manager):
    target = "OU=Archive,DC=test,DC=local"
    assert parse_response(ou_tools.move_ou("bad", target))["success"] is False
    assert parse_response(ou_tools.move_ou(OU, target))["error"].startswith("OU not found")

    calls = iter([[_ou()], []])
    mock_ldap_manager.search.side_effect = lambda **_: next(calls)
    assert parse_response(ou_tools.move_ou(OU, target))["error"].startswith("Parent OU not found")

    mock_ldap_manager.search.side_effect = None
    mock_ldap_manager.search.return_value = [_ou()]
    mock_ldap_manager.move.side_effect = Exception("x")
    assert parse_response(ou_tools.move_ou(OU, target))["success"] is False


def test_move_organizational_unit_alias_param_names(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [_ou()]
    target = "OU=Archive,DC=test,DC=local"
    assert (
        parse_response(
            ou_tools.move_organizational_unit(source_dn=OU, destination_parent_dn=target)
        )["success"]
        is True
    )


# ----------------------------------------------------------------- move_object

COMPUTER = "CN=PC01,CN=Computers,DC=test,DC=local"
COMPUTER_CLASSES = ["top", "person", "organizationalPerson", "user", "computer"]


def _computer(dn=COMPUTER, **attrs):
    attrs.setdefault("userAccountControl", 4096)
    return ldap_entry(dn, objectClass=COMPUTER_CLASSES, sAMAccountName="PC01$", **attrs)


def _move_searches(mock_ldap_manager, obj, target):
    """First BASE search reads the object, the second one the target."""
    calls = iter([obj, target])
    mock_ldap_manager.search.side_effect = lambda **_: next(calls)


def test_move_object_success(ou_tools, mock_ldap_manager):
    _move_searches(mock_ldap_manager, [_computer()], [_ou()])
    data = parse_response(ou_tools.move_object(COMPUTER, OU))
    assert data["success"] is True
    assert data["new_dn"] == f"CN=PC01,{OU}"
    mock_ldap_manager.move.assert_called_once_with(COMPUTER, OU)
    reads = [c.kwargs for c in mock_ldap_manager.search.call_args_list]
    assert [r["search_base"] for r in reads] == [COMPUTER, OU]
    assert "objectClass" in reads[0]["attributes"]
    assert "userAccountControl" in reads[0]["attributes"]
    assert "objectClass" in reads[1]["attributes"]


@pytest.mark.parametrize(
    "classes",
    [
        ["top", "person", "organizationalPerson", "user"],
        ["top", "group"],
        ["top", "person", "organizationalPerson", "contact"],
    ],
    ids=["user", "group", "contact"],
)
def test_move_object_accepts_each_supported_type(ou_tools, mock_ldap_manager, classes):
    obj = ldap_entry("CN=x,OU=Old,DC=test,DC=local", objectClass=classes, sAMAccountName="x")
    _move_searches(mock_ldap_manager, [obj], [_ou()])
    assert parse_response(ou_tools.move_object(obj["dn"], OU))["success"] is True


def test_move_object_keeps_escaped_rdn(ou_tools, mock_ldap_manager):
    user = "CN=Smith\\, John,OU=Old,DC=test,DC=local"
    obj = ldap_entry(user, objectClass=["top", "user"], sAMAccountName="jsmith")
    _move_searches(mock_ldap_manager, [obj], [_ou()])
    data = parse_response(ou_tools.move_object(user, OU))
    assert data["success"] is True
    assert data["new_dn"] == f"CN=Smith\\, John,{OU}"


def test_move_object_missing_object_target_and_failure(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = []
    assert parse_response(ou_tools.move_object(COMPUTER, OU))["error"].startswith(
        "Object not found"
    )

    _move_searches(mock_ldap_manager, [_computer()], [])
    assert parse_response(ou_tools.move_object(COMPUTER, OU))["error"].startswith(
        "Target OU not found"
    )

    _move_searches(mock_ldap_manager, [_computer()], [_ou()])
    mock_ldap_manager.move.side_effect = Exception("x")
    assert parse_response(ou_tools.move_object(COMPUTER, OU))["success"] is False


@pytest.mark.parametrize(
    "classes,hint",
    [
        (OU_CLASSES, "move_organizational_unit"),
        (["top", "container"], "only users, groups, computers and contacts"),
        (["top", "groupPolicyContainer"], "only users, groups, computers and contacts"),
    ],
    ids=["ou", "container", "gpo"],
)
def test_move_object_refuses_unsupported_object_types(ou_tools, mock_ldap_manager, classes, hint):
    obj = ldap_entry("CN=x,OU=Old,DC=test,DC=local", objectClass=classes)
    mock_ldap_manager.search.return_value = [obj]
    data = parse_response(ou_tools.move_object(obj["dn"], OU))
    assert data["success"] is False
    assert hint in data["error"]
    mock_ldap_manager.move.assert_not_called()


def test_move_object_into_itself_rejected_without_ldap(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.move_object(OU, f"OU=Child,{OU}"))
    assert data["success"] is False
    mock_ldap_manager.search.assert_not_called()
    mock_ldap_manager.move.assert_not_called()


@pytest.mark.parametrize(
    "entry",
    [
        ldap_entry(
            "CN=Domain Admins,CN=Users,DC=test,DC=local",
            objectClass=["top", "group"],
            sAMAccountName="Domain Admins",
        ),
        ldap_entry(
            "CN=admin2,OU=Old,DC=test,DC=local",
            objectClass=["top", "user"],
            sAMAccountName="admin2",
            adminCount=1,
        ),
        _computer("CN=DC01,OU=Domain Controllers,DC=test,DC=local", userAccountControl=532480),
        _computer("CN=RODC1,OU=Domain Controllers,DC=test,DC=local", userAccountControl=83890176),
    ],
    ids=["privileged-name", "admincount", "domain-controller", "rodc"],
)
def test_move_object_refuses_privileged_targets(ou_tools, mock_ldap_manager, entry):
    mock_ldap_manager.search.return_value = [entry]
    data = parse_response(ou_tools.move_object(entry["dn"], OU))
    assert data["success"] is False
    assert data["error_code"] == "protected_target"
    mock_ldap_manager.move.assert_not_called()


def test_move_object_domain_controller_allowed_when_protection_is_off(ou_tools, mock_ldap_manager):
    mock_ldap_manager.security_config.protect_privileged_targets = False
    dc = _computer("CN=DC01,OU=Domain Controllers,DC=test,DC=local", userAccountControl=532480)
    _move_searches(mock_ldap_manager, [dc], [_ou()])
    assert parse_response(ou_tools.move_object(dc["dn"], OU))["success"] is True


@pytest.mark.parametrize(
    "target,classes",
    [
        ("DC=test,DC=local", ["top", "domain", "domainDNS"]),
        ("CN=Users,DC=test,DC=local", ["top", "container"]),
        ("cn=computers,dc=test,dc=local", ["top", "container"]),
    ],
    ids=["domain-root", "users", "computers-lowercase"],
)
def test_move_object_allowed_non_ou_targets(ou_tools, mock_ldap_manager, target, classes):
    _move_searches(mock_ldap_manager, [_computer()], [ldap_entry(target, objectClass=classes)])
    assert parse_response(ou_tools.move_object(COMPUTER, target))["success"] is True


@pytest.mark.parametrize(
    "target,classes",
    [
        ("CN=System,DC=test,DC=local", ["top", "container"]),
        ("CN=AdminSDHolder,CN=System,DC=test,DC=local", ["top", "container"]),
        ("CN=ForeignSecurityPrincipals,DC=test,DC=local", ["top", "container"]),
        ("CN=Users,OU=Sales,DC=test,DC=local", ["top", "container"]),
        ("CN=Some Group,OU=Sales,DC=test,DC=local", ["top", "group"]),
    ],
    ids=["system", "adminsdholder", "fsp", "nested-users-lookalike", "group"],
)
def test_move_object_refuses_other_targets(ou_tools, mock_ldap_manager, target, classes):
    _move_searches(mock_ldap_manager, [_computer()], [ldap_entry(target, objectClass=classes)])
    data = parse_response(ou_tools.move_object(COMPUTER, target))
    assert data["success"] is False
    assert "is not allowed" in data["error"]
    mock_ldap_manager.move.assert_not_called()


# ----------------------------------------------------------- get_ou_contents


def test_get_ou_contents_types_and_counts(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [
        ldap_entry("CN=u," + OU, objectClass=["top", "user"], sAMAccountName="u"),
        ldap_entry("CN=c," + OU, objectClass=["top", "user", "computer"], sAMAccountName="c$"),
        ldap_entry("CN=g," + OU, objectClass=["top", "group"], name="g"),
        _ou("OU=s," + OU),
        ldap_entry("CN=z," + OU, objectClass=["top"], name="z"),
    ]
    data = parse_response(ou_tools.get_ou_contents(OU))
    assert data["total_count"] == 5
    assert data["type_counts"] == {
        "computer": 1,
        "group": 1,
        "organizationalUnit": 1,
        "unknown": 1,
        "user": 1,
    }


def test_get_ou_contents_filter_by_type(ou_tools, mock_ldap_manager):
    ou_tools.get_ou_contents(OU, object_types=["computer"])
    assert mock_ldap_manager.search.call_args.kwargs["search_filter"] == "(|(objectClass=computer))"


def test_get_ou_contents_invalid_inputs_and_failure(ou_tools, mock_ldap_manager):
    assert parse_response(ou_tools.get_ou_contents("bad"))["success"] is False
    assert parse_response(ou_tools.get_ou_contents(OU, object_types=["nope"]))["success"] is False
    mock_ldap_manager.search.side_effect = Exception("x")
    assert parse_response(ou_tools.get_ou_contents(OU))["success"] is False


# ------------------------------------------------------------------- helpers


def test_parse_gp_link_well_formed(ou_tools):
    link = (
        "[LDAP://cn={AAA},cn=policies,cn=system,DC=test,DC=local;0]"
        "[LDAP://cn={BBB},cn=policies,cn=system,DC=test,DC=local;2]"
    )
    gpos = ou_tools._parse_gp_link(link)
    assert [g["guid"] for g in gpos] == ["AAA", "BBB"]
    assert [g["enabled"] for g in gpos] == [True, False]
    assert gpos[1]["options"] == 2


@pytest.mark.parametrize("link", ["", "garbage", "[no-semicolon]"])
def test_parse_gp_link_malformed_returns_empty(ou_tools, link):
    assert ou_tools._parse_gp_link(link) == []


def test_calculate_ou_level(ou_tools):
    base = "DC=test,DC=local"
    assert ou_tools._calculate_ou_level(base, base) == 0
    assert ou_tools._calculate_ou_level("OU=A," + base, base) == 1
    assert ou_tools._calculate_ou_level("OU=B,OU=A," + base, base) == 2
    assert ou_tools._calculate_ou_level("OU=A,DC=other,DC=com", base) == 0


@pytest.mark.parametrize("dn", ["", "OU=,DC=x", "noequals,DC=x", "=v,DC=x"])
def test_validate_dn_rejects_malformed(ou_tools, dn):
    assert ou_tools._validate_dn(dn) is False


def test_validate_dn_accepts_good(ou_tools):
    assert ou_tools._validate_dn(OU) is True


def test_extract_ou_name_and_validate_ou_dn(ou_tools):
    assert ou_tools._extract_ou_name(OU) == "Sales"
    assert ou_tools._extract_ou_name("CN=x,DC=y") == ""
    assert ou_tools._validate_ou_dn(OU) is True
    assert ou_tools._validate_ou_dn("CN=x,DC=y") is False


def test_schema_info(ou_tools):
    assert "delete_ou" in ou_tools.get_schema_info()["operations"]


# ------------------------------------------------ B-02: counting must not swallow errors


def test_count_child_objects_propagates_error(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = Exception("ldap down")
    with pytest.raises(Exception, match="ldap down"):
        ou_tools._count_child_objects(OU)


def test_count_sub_ous_propagates_error(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = Exception("ldap down")
    with pytest.raises(Exception, match="ldap down"):
        ou_tools._count_sub_ous(OU)


def test_delete_ou_refuses_when_child_count_fails(ou_tools, mock_ldap_manager):
    def search(search_base, search_filter, attributes=None, search_scope=2, **_):
        if search_filter == "(objectClass=*)":
            raise Exception("count failed")
        return [_ou(search_base)]

    mock_ldap_manager.search.side_effect = search
    data = parse_response(ou_tools.delete_ou(OU, force=False))
    assert data["success"] is False
    assert "count failed" in data["error"]
    mock_ldap_manager.delete.assert_not_called()


def test_get_ou_reports_error_when_counts_fail(ou_tools, mock_ldap_manager):
    def search(search_base, search_filter, attributes=None, search_scope=2, **_):
        if search_filter == "(objectClass=*)":
            raise Exception("count failed")
        return [_ou(search_base)]

    mock_ldap_manager.search.side_effect = search
    data = parse_response(ou_tools.get_ou(OU))
    assert data["success"] is False
    assert "computed" not in data


# ------------------------------------------------- config/validator hardening

OUTSIDE = "OU=X,DC=evil,DC=com"


@pytest.mark.parametrize(
    "call",
    [
        lambda t: t.list_ous(parent_ou=OUTSIDE),
        lambda t: t.list_ous(filter_criteria="(name=a*"),
        lambda t: t.list_ous(filter_criteria=")(objectClass=*"),
        lambda t: t.get_ou(OUTSIDE),
        lambda t: t.create_ou("Sales", parent_ou=OUTSIDE),
        lambda t: t.modify_ou(OUTSIDE, {"description": "x"}),
        lambda t: t.delete_ou(OUTSIDE),
        lambda t: t.delete_ou(OUTSIDE, force=True),
        lambda t: t.move_ou(OUTSIDE, "DC=test,DC=local"),
        lambda t: t.move_ou(OU, OUTSIDE),
        lambda t: t.move_object(OUTSIDE, OU),
        lambda t: t.move_object(COMPUTER, OUTSIDE),
        lambda t: t.get_ou_contents(OUTSIDE),
    ],
    ids=[
        "list-parent",
        "list-unbalanced",
        "list-breakout",
        "get",
        "create-parent",
        "modify",
        "delete",
        "delete-force",
        "move-src",
        "move-dest",
        "move-object-src",
        "move-object-dest",
        "contents",
    ],
)
def test_ou_tools_reject_unconfined_or_hostile_input_without_ldap(
    ou_tools, mock_ldap_manager, call
):
    data = parse_response(call(ou_tools))
    assert data["success"] is False
    for name in ("search", "add", "modify", "delete", "move"):
        getattr(mock_ldap_manager, name).assert_not_called()


def test_outside_base_error_text_differs_from_invalid_dn(ou_tools):
    outside = parse_response(ou_tools.get_ou(OUTSIDE))
    malformed = parse_response(ou_tools.get_ou("not a dn"))
    assert "outside" in outside["error"]
    assert "Invalid DN" in malformed["error"]
    assert "outside" not in malformed["error"]


def test_create_ou_escapes_name_rdn(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.create_ou("Sales,OU=Admins"))
    assert data["success"] is True
    dn = mock_ldap_manager.add.call_args.args[0]
    assert dn.startswith("OU=Sales\\,OU\\=Admins,")
    assert dn.endswith("DC=test,DC=local")


def test_get_ou_contents_computer_branch_uses_configured_class(
    ou_tools, mock_ldap_manager, ad_settings
):
    ad_settings.computer_object_class = "device"
    ou_tools.get_ou_contents(OU, ["computer"])
    assert mock_ldap_manager.search.call_args.kwargs["search_filter"] == "(|(objectClass=device))"


def test_ou_level_and_gplink_fallbacks_are_preserved(ou_tools):
    assert ou_tools._calculate_ou_level(None, "DC=test,DC=local") == 0
    assert ou_tools._parse_gp_link(None) == []


# ------------------------------------------- base_dn protection (review CR-02)

BASE = "DC=test,DC=local"


def test_delete_ou_rejects_base_dn_itself(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.side_effect = _tree({})
    data = parse_response(ou_tools.delete_ou(BASE, force=True))
    assert data["success"] is False
    mock_ldap_manager.delete.assert_not_called()
    mock_ldap_manager.search.assert_not_called()


def test_modify_ou_rejects_base_dn_itself(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.modify_ou(BASE, {"description": "x"}))
    assert data["success"] is False
    mock_ldap_manager.modify.assert_not_called()


def test_move_ou_rejects_base_dn_as_source(ou_tools, mock_ldap_manager):
    data = parse_response(ou_tools.move_ou(BASE, "OU=Archive,DC=test,DC=local"))
    assert data["success"] is False
    mock_ldap_manager.move.assert_not_called()


def test_move_ou_rejects_parent_beneath_itself(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [_ou()]
    for target in (OU, "OU=Child," + OU):
        data = parse_response(ou_tools.move_ou(OU, target))
        assert data["success"] is False
    mock_ldap_manager.move.assert_not_called()


def test_move_ou_new_dn_escapes_special_characters(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = [ldap_entry(OU, objectClass=OU_CLASSES, name="A,B")]
    data = parse_response(ou_tools.move_ou(OU, "OU=Archive,DC=test,DC=local"))
    assert data["new_dn"] == "OU=A\\,B,OU=Archive,DC=test,DC=local"


def test_get_ou_statistics_formats_stats_not_flag(ou_tools, mock_ldap_manager):
    mock_ldap_manager.search.return_value = []
    data = parse_response(ou_tools.get_ou_statistics(OU))
    assert data["ou_dn"] == OU
    assert data["total_objects"] == 0


def test_get_ou_statistics_counts_populated_tree(ou_tools, mock_ldap_manager):
    def entry(dn, classes):
        return {"dn": dn, "attributes": {"objectClass": classes, "name": dn.split(",")[0][3:]}}

    children = [
        entry("CN=u1," + OU, ["top", "person", "user"]),
        entry("CN=u2," + OU, ["top", "person", "user"]),
        entry("CN=g1," + OU, ["top", "group"]),
        entry("CN=pc1," + OU, ["top", "user", "computer"]),
        entry("OU=sub," + OU, ["top", "organizationalUnit"]),
    ]
    mock_ldap_manager.search.return_value = children
    data = parse_response(ou_tools.get_ou_statistics(OU))
    assert data["total_objects"] == 5
    assert data["users"] == 2
    assert data["groups"] == 1
    assert data["computers"] == 1
    assert data["sub_ous"] == 1
    assert data["truncated"] is False


# ------------------------------------------- allow-lists and caps (SEC-03/06)


@pytest.mark.parametrize("attr", ["gPLink", "gPOptions", "nTSecurityDescriptor", "bogus"])
def test_modify_ou_rejects_disallowed_with_no_ldap_calls(ou_tools, mock_ldap_manager, attr):
    data = parse_response(ou_tools.modify_ou(OU, {"description": "x", attr: "v"}))
    assert data["success"] is False
    assert data["error_code"] == "attribute_not_allowed"
    assert attr in data["rejected_attributes"]
    mock_ldap_manager.search.assert_not_called()
    mock_ldap_manager.modify.assert_not_called()


@pytest.mark.parametrize("attr", ["gPLink", "nTSecurityDescriptor"])
def test_create_ou_rejects_disallowed_additional_attributes(ou_tools, mock_ldap_manager, attr):
    data = parse_response(ou_tools.create_ou("Eng", additional_attributes={attr: "v"}))
    assert data["success"] is False
    assert data["error_code"] == "attribute_not_allowed"
    mock_ldap_manager.search.assert_not_called()
    mock_ldap_manager.add.assert_not_called()


def test_create_ou_first_class_params_unaffected(ou_tools, mock_ldap_manager):
    data = parse_response(
        ou_tools.create_ou(
            "Eng",
            description="d",
            managed_by="CN=a,DC=test,DC=local",
            additional_attributes={"l": "x"},
        )
    )
    assert data["success"] is True


def test_list_ous_capped(ou_tools, mock_ldap_manager):
    mock_ldap_manager.security_config.max_list_results = 2
    mock_ldap_manager.search.return_value = [_ou(f"OU=O{i},DC=test,DC=local") for i in range(3)]
    data = parse_response(ou_tools.list_ous())
    assert data["count"] == 2 and data["truncated"] is True and data["result_limit"] == 2


def test_get_ou_contents_capped(ou_tools, mock_ldap_manager):
    mock_ldap_manager.security_config.max_list_results = 1
    mock_ldap_manager.search.return_value = [
        ldap_entry(f"CN=u{i},{OU}", objectClass=["top", "user"], sAMAccountName=f"u{i}")
        for i in range(2)
    ]
    data = parse_response(ou_tools.get_ou_contents(OU))
    assert data["total_count"] == 1 and data["truncated"] is True


def test_delete_ou_force_walks_every_child_beyond_cap(ou_tools, mock_ldap_manager):
    mock_ldap_manager.security_config.max_list_results = 1
    kids = [f"CN=u{i},{OU}" for i in range(4)]
    mock_ldap_manager.search.side_effect = _tree(
        {OU: [ldap_entry(k, objectClass=["top", "user"]) for k in kids]}
    )
    data = parse_response(ou_tools.delete_ou(OU, force=True))
    assert data["success"] is True
    deleted = [c.args[0] for c in mock_ldap_manager.delete.call_args_list]
    assert set(kids) <= set(deleted) and deleted[-1] == OU
    for call in mock_ldap_manager.search.call_args_list:
        assert "size_limit" not in call.kwargs
