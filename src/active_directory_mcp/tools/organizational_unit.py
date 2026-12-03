"""Organizational Unit management tools for Active Directory."""

import logging
from typing import Any, Dict, List, Optional, Set, cast

import ldap3
from ldap3 import MODIFY_REPLACE
from ldap3.utils.dn import safe_rdn
from mcp.types import TextContent as Content

from .. import validation
from ..core.logging import log_ldap_operation
from ..validation import ValidationError
from .base import BaseTool

# Object classes move_object accepts (computer is also a user).
_MOVABLE_CLASSES = frozenset({"user", "group", "computer", "contact"})
# SERVER_TRUST_ACCOUNT (DC) and PARTIAL_SECRETS_ACCOUNT (RODC).
_DOMAIN_CONTROLLER_UAC = 0x2000 | 0x04000000

logger = logging.getLogger("active-directory-mcp.OrganizationalUnitTools")


class OrganizationalUnitTools(BaseTool):
    """Tools for managing Active Directory Organizational Units."""

    def _dn_error(self, operation: str, exc: ValidationError, **dns: str) -> List[Content]:
        """Structured rejection for a malformed or out-of-base_dn DN (no LDAP call made)."""
        reason = str(exc)
        if "outside the configured base DN" in reason:
            error = "DN is outside the configured base DN"
        else:
            error = f"Invalid DN format: {reason}"
        payload: Dict[str, Any] = {"success": False, "error": error}
        payload.update(dns)
        return self._format_response(payload, operation)

    def list_ous(
        self,
        parent_ou: Optional[str] = None,
        filter_criteria: Optional[str] = None,
        attributes: Optional[List[str]] = None,
        recursive: bool = True,
    ) -> List[Content]:
        """
        List Organizational Units in Active Directory.

        Args:
            parent_ou: Parent OU to search in (optional, defaults to base DN)
            filter_criteria: Additional LDAP filter criteria (optional)
            attributes: Specific attributes to retrieve (optional)
            recursive: Search recursively in sub-OUs (default: True)

        Returns:
            List of MCP content objects with OU information
        """
        search_base = parent_ou or self.ldap.ad_config.base_dn
        try:
            # Determine search base (confined to base_dn)
            if parent_ou:
                search_base = self._confined_dn(parent_ou)

            # Build search filter (filter_criteria validated before any LDAP call)
            search_filter = validation.combine_filters(
                "(objectClass=organizationalUnit)", filter_criteria or None
            )

            # Determine search scope
            search_scope = ldap3.SUBTREE if recursive else 1  # 1 = ONELEVEL equivalent

            # Determine attributes to retrieve
            if attributes is None:
                attributes = [
                    "name",
                    "description",
                    "managedBy",
                    "whenCreated",
                    "whenChanged",
                    "gPLink",
                    "gPOptions",
                    "streetAddress",
                    "l",
                    "st",
                    "postalCode",
                    "c",
                ]

            self.logger.info(f"Listing OUs from {search_base} (recursive: {recursive})")

            # Perform search
            results, truncated, limit = self._capped_search(
                search_base=search_base,
                search_filter=search_filter,
                attributes=attributes,
                search_scope=search_scope,
            )

            # Process results
            ous = []
            for entry in results:
                ou_info = {
                    "dn": entry["dn"],
                    "name": self._get_attr_value(entry["attributes"], "name", ""),
                    "description": self._get_attr_value(entry["attributes"], "description", ""),
                    "level": self._calculate_ou_level(entry["dn"], search_base),
                }

                # Add managed by information
                managed_by = self._get_attr_value(entry["attributes"], "managedBy")
                if managed_by:
                    ou_info["managedBy"] = managed_by

                # Add GP Link information if present
                gp_link = entry["attributes"].get("gPLink", [])
                if gp_link:
                    ou_info["linkedGPOs"] = self._parse_gp_link(gp_link[0])

                # Add additional attributes if present
                for attr in attributes:
                    if (
                        attr not in ["name", "description", "managedBy", "gPLink"]
                        and attr in entry["attributes"]
                    ):
                        value = entry["attributes"][attr]
                        if isinstance(value, list) and len(value) == 1:
                            ou_info[attr] = value[0]
                        else:
                            ou_info[attr] = value

                ous.append(ou_info)

            # Sort by level and name for better organization
            ous.sort(key=lambda x: (x["level"], x["name"]))

            log_ldap_operation("list_ous", search_base, True, f"Found {len(ous)} OUs")

            response_data = {
                "organizational_units": ous,
                "count": len(ous),
                "search_base": search_base,
                "recursive": recursive,
                "filter": search_filter,
                **self._cap_metadata(truncated, limit),
            }

            return self._format_response(response_data, "list_ous")

        except ValidationError as e:
            return self._validation_error_response(e, "list_ous", search_base)
        except Exception as e:
            return self._handle_ldap_error(e, "list_ous", search_base)

    def get_ou(self, ou_dn: str, attributes: Optional[List[str]] = None) -> List[Content]:
        """
        Get detailed information about a specific Organizational Unit.

        Args:
            ou_dn: Distinguished name of the OU
            attributes: Specific attributes to retrieve (optional)

        Returns:
            List of MCP content objects with OU information
        """
        try:
            # Validate DN (well formed and confined to base_dn) before any LDAP call
            try:
                ou_dn = self._confined_dn(ou_dn)
            except ValidationError as exc:
                return self._dn_error("get_ou", exc, ou_dn=ou_dn)

            # Determine attributes to retrieve
            if attributes is None:
                attributes = [
                    "name",
                    "description",
                    "managedBy",
                    "whenCreated",
                    "whenChanged",
                    "gPLink",
                    "gPOptions",
                    "streetAddress",
                    "l",
                    "st",
                    "postalCode",
                    "c",
                    "objectGUID",
                    "objectSid",
                ]

            self.logger.info(f"Getting OU information for: {ou_dn}")

            # Perform search
            results = self.ldap.search(
                search_base=ou_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=attributes,
                search_scope=ldap3.BASE,
            )

            if not results:
                log_ldap_operation("get_ou", ou_dn, False, "OU not found")
                return self._format_response(
                    {"success": False, "error": f"OU not found: {ou_dn}", "ou_dn": ou_dn}, "get_ou"
                )

            ou_entry = results[0]
            ou_info = {"dn": ou_entry["dn"], "attributes": ou_entry["attributes"]}

            # Add computed fields
            ou_info["computed"] = {
                "child_objects_count": self._count_child_objects(ou_dn),
                "sub_ous_count": self._count_sub_ous(ou_dn),
                "level": self._calculate_ou_level(ou_dn, self.ldap.ad_config.base_dn),
            }

            # Parse GP Links if present
            gp_link = ou_entry["attributes"].get("gPLink", [])
            if gp_link:
                ou_info["computed"]["linked_gpos"] = self._parse_gp_link(gp_link[0])

            log_ldap_operation("get_ou", ou_dn, True, f"Retrieved OU: {ou_dn}")

            return self._format_response(ou_info, "get_ou")

        except Exception as e:
            return self._handle_ldap_error(e, "get_ou", ou_dn)

    def create_ou(
        self,
        name: str,
        parent_ou: Optional[str] = None,
        description: Optional[str] = None,
        managed_by: Optional[str] = None,
        additional_attributes: Optional[Dict[str, Any]] = None,
    ) -> List[Content]:
        """
        Create a new Organizational Unit.

        Args:
            name: Name of the OU
            parent_ou: Parent OU DN (optional, defaults to base DN)
            description: OU description (optional)
            managed_by: DN of user/group managing this OU (optional)
            additional_attributes: Additional attributes to set (optional)

        Returns:
            List of MCP content objects with creation result
        """
        try:
            if additional_attributes:
                rejection = self._check_modify_attributes(
                    "ou", additional_attributes, "create_ou", name
                )
                if rejection is not None:
                    return rejection

            # Determine parent OU
            if parent_ou is None:
                parent_ou = self.ldap.ad_config.base_dn

            # Build DN (escaped RDN value, parent confined to base_dn)
            ou_dn = validation.build_dn("OU", name, parent_ou, self.ldap.ad_config.base_dn)

            # Check if OU already exists
            existing_ou = self.ldap.search(
                search_base=ou_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["name"],
                search_scope=ldap3.BASE,
            )

            if existing_ou:
                log_ldap_operation("create_ou", ou_dn, False, "OU already exists")
                return self._format_response(
                    {
                        "success": False,
                        "error": f"OU '{name}' already exists in {parent_ou}",
                        "ou_name": name,
                        "parent_ou": parent_ou,
                    },
                    "create_ou",
                )

            # Prepare OU attributes
            ou_attributes = {"objectClass": ["top", "organizationalUnit"], "name": name, "ou": name}

            if description:
                ou_attributes["description"] = description

            if managed_by:
                ou_attributes["managedBy"] = managed_by

            # Add additional attributes
            if additional_attributes:
                ou_attributes.update(additional_attributes)

            self.logger.info(f"Creating OU: {name} ({ou_dn})")

            # Create OU
            success = self.ldap.add(ou_dn, ou_attributes)

            if success:
                log_ldap_operation("create_ou", ou_dn, True, f"Created OU: {name}")

                return self._success_response(
                    f"OU '{name}' created successfully",
                    {"ou_name": name, "dn": ou_dn, "parent_ou": parent_ou},
                )
            else:
                raise Exception("Failed to create OU")

        except ValidationError as e:
            return self._validation_error_response(e, "create_ou", parent_ou or "")
        except Exception as e:
            return self._handle_ldap_error(e, "create_ou", ou_dn if "ou_dn" in locals() else name)

    def modify_ou(self, ou_dn: str, attributes: Dict[str, Any]) -> List[Content]:
        """
        Modify OU attributes.

        Args:
            ou_dn: OU distinguished name to modify
            attributes: Dictionary of attributes to modify

        Returns:
            List of MCP content objects with modification result
        """
        try:
            # Attribute allow-list first: no LDAP call for a disallowed attribute
            rejection = self._check_modify_attributes("ou", attributes, "modify_ou", ou_dn)
            if rejection is not None:
                return rejection

            # Validate DN (well formed and confined to base_dn) before any LDAP call
            try:
                ou_dn = self._confined_dn(ou_dn, allow_base=False)
            except ValidationError as exc:
                return self._dn_error("modify_ou", exc, ou_dn=ou_dn)

            # Check if OU exists
            existing_ou = self.ldap.search(
                search_base=ou_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["name"],
                search_scope=ldap3.BASE,
            )

            if not existing_ou:
                return self._format_response(
                    {"success": False, "error": f"OU not found: {ou_dn}", "ou_dn": ou_dn},
                    "modify_ou",
                )

            # Prepare modifications
            modifications = {}
            for attr, value in attributes.items():
                if isinstance(value, list):
                    modifications[attr] = [(MODIFY_REPLACE, value)]
                else:
                    modifications[attr] = [(MODIFY_REPLACE, [value])]

            self.logger.info(f"Modifying OU: {ou_dn}")

            # Apply modifications
            success = self.ldap.modify(ou_dn, modifications)

            if success:
                log_ldap_operation("modify_ou", ou_dn, True, f"Modified OU: {ou_dn}")

                return self._success_response(
                    f"OU '{ou_dn}' modified successfully",
                    {"ou_dn": ou_dn, "modified_attributes": list(attributes.keys())},
                )
            else:
                raise Exception("Failed to modify OU attributes")

        except Exception as e:
            return self._handle_ldap_error(e, "modify_ou", ou_dn)

    def delete_ou(self, ou_dn: str, force: bool = False) -> List[Content]:
        """
        Delete an Organizational Unit.

        Args:
            ou_dn: OU distinguished name to delete
            force: Force deletion even if OU contains objects (default: False)

        Returns:
            List of MCP content objects with deletion result
        """
        try:
            # Validate DN (well formed and confined to base_dn) before any LDAP call
            try:
                ou_dn = self._confined_dn(ou_dn, allow_base=False)
            except ValidationError as exc:
                return self._dn_error("delete_ou", exc, ou_dn=ou_dn)

            # Check if OU exists
            existing_ou = self.ldap.search(
                search_base=ou_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["name"],
                search_scope=ldap3.BASE,
            )

            if not existing_ou:
                return self._format_response(
                    {"success": False, "error": f"OU not found: {ou_dn}", "ou_dn": ou_dn},
                    "delete_ou",
                )

            # Check for child objects if not forcing
            if not force:
                child_count = self._count_child_objects(ou_dn)
                if child_count > 0:
                    return self._format_response(
                        {
                            "success": False,
                            "error": "OU contains child objects. Use force=True to delete anyway.",
                            "ou_dn": ou_dn,
                            "child_count": child_count,
                        },
                        "delete_ou",
                    )

            self.logger.info(f"Deleting OU: {ou_dn} (force: {force})")

            # If forcing deletion, delete all child objects first
            if force:
                self._delete_ou_contents(ou_dn)

            # Delete OU
            success = self.ldap.delete(ou_dn)

            if success:
                log_ldap_operation("delete_ou", ou_dn, True, f"Deleted OU: {ou_dn}")

                return self._success_response(
                    f"OU '{ou_dn}' deleted successfully", {"ou_dn": ou_dn, "forced": force}
                )
            else:
                raise Exception("Failed to delete OU")

        except Exception as e:
            return self._handle_ldap_error(e, "delete_ou", ou_dn)

    def move_object(self, object_dn: str, new_parent_dn: str) -> List[Content]:
        """
        Move a user, group, computer or contact to another OU.

        Allowed targets are an OU, the domain root and the default ``CN=Users`` and
        ``CN=Computers`` containers directly under base_dn. Other containers
        (``CN=System``, ``CN=AdminSDHolder,CN=System``, ...) are refused: an account
        moved there drops out of the usual views and its OU-linked GPOs. Domain
        controllers are refused like privileged accounts.

        Args:
            object_dn: Distinguished name of the object to move
            new_parent_dn: Distinguished name of the target OU or default container

        Returns:
            List of MCP content objects with result
        """
        try:
            # Validate DNs (well formed and confined to base_dn) before any LDAP call
            try:
                object_dn = self._confined_dn(object_dn, allow_base=False)
                new_parent_dn = self._confined_dn(new_parent_dn)
                if validation.is_dn_under(new_parent_dn, object_dn):
                    raise ValidationError(
                        "new_parent_dn must not be the object itself or beneath it"
                    )
            except ValidationError as exc:
                return self._dn_error(
                    "move_object", exc, object_dn=object_dn, new_parent_dn=new_parent_dn
                )

            existing = self.ldap.search(
                search_base=object_dn,
                search_filter="(objectClass=*)",
                attributes=["objectClass", "sAMAccountName", "adminCount", "userAccountControl"],
                search_scope=ldap3.BASE,
            )
            if not existing:
                return self._move_object_error(f"Object not found: {object_dn}", object_dn)
            attributes = existing[0]["attributes"]
            classes = self._object_classes(attributes)
            if not classes & _MOVABLE_CLASSES:
                if "organizationalunit" in classes:
                    hint = "it is an OU; use move_organizational_unit"
                else:
                    hint = "only users, groups, computers and contacts can be moved"
                return self._move_object_error(f"Cannot move {object_dn}: {hint}", object_dn)

            name = self._get_attr_value(attributes, "sAMAccountName", "")
            refusal = self._protected_target_refusal(
                "move_object", [name], self._get_attr_value(attributes, "adminCount")
            )
            if refusal is not None:
                return refusal
            uac = self._to_int(self._get_attr_value(attributes, "userAccountControl"), 0)
            if (
                uac & _DOMAIN_CONTROLLER_UAC
                and self.ldap.security_config.protect_privileged_targets
            ):
                self.logger.warning(f"move_object: refused domain controller '{object_dn}'")
                return self._format_response(
                    {
                        "success": False,
                        "error_code": "protected_target",
                        "error": (
                            f"'{name or object_dn}' is a domain controller account; moving it "
                            "out of its OU removes the Default Domain Controllers Policy. Set "
                            "security.protect_privileged_targets to false in the server "
                            "configuration to permit it."
                        ),
                        "operation": "move_object",
                        "target": name or object_dn,
                        "setting": "security.protect_privileged_targets",
                    },
                    "move_object",
                )

            # The target must exist and be an OU, the domain root or a default container
            parent = self.ldap.search(
                search_base=new_parent_dn,
                search_filter="(objectClass=*)",
                attributes=["objectClass"],
                search_scope=ldap3.BASE,
            )
            if not parent:
                return self._move_object_error(
                    f"Target OU not found: {new_parent_dn}", object_dn, new_parent_dn
                )
            if not self._is_allowed_move_target(new_parent_dn, parent[0]["attributes"]):
                return self._move_object_error(
                    f"Target {new_parent_dn} is not allowed: use an OU, the domain root or "
                    "the default CN=Users / CN=Computers container",
                    object_dn,
                    new_parent_dn,
                )

            self.logger.info(f"Moving {object_dn} to {new_parent_dn}")

            success = self.ldap.move(object_dn, new_parent_dn)

            if success:
                new_dn = "+".join(safe_rdn(object_dn, decompose=False)) + "," + new_parent_dn
                log_ldap_operation("move_object", object_dn, True, f"Moved to: {new_dn}")
                return self._success_response(
                    "Object moved successfully",
                    {"old_dn": object_dn, "new_dn": new_dn, "new_parent_dn": new_parent_dn},
                )
            else:
                raise Exception("Failed to move object")

        except Exception as e:
            return self._handle_ldap_error(e, "move_object", object_dn)

    @staticmethod
    def _object_classes(attributes: Dict[str, Any]) -> Set[str]:
        """Lower-cased objectClass values of an entry."""
        value = attributes.get("objectClass") or []
        if isinstance(value, str):
            value = [value]
        return {str(item).lower() for item in value}

    def _is_allowed_move_target(self, dn: str, attributes: Dict[str, Any]) -> bool:
        """An OU, the domain root, or the default Users / Computers container."""
        classes = self._object_classes(attributes)
        if classes & {"organizationalunit", "domain", "domaindns"}:
            return True
        if "container" not in classes:
            return False
        base = self._base_dn()
        return any(
            validation.is_dn_under(dn, default) and validation.is_dn_under(default, dn)
            for default in (f"CN=Users,{base}", f"CN=Computers,{base}")
        )

    def _move_object_error(
        self, error: str, object_dn: str, new_parent_dn: Optional[str] = None
    ) -> List[Content]:
        payload: Dict[str, Any] = {"success": False, "error": error, "object_dn": object_dn}
        if new_parent_dn is not None:
            payload["new_parent_dn"] = new_parent_dn
        return self._format_response(payload, "move_object")

    def move_ou(self, ou_dn: str, new_parent_dn: str) -> List[Content]:
        """
        Move an OU to a new parent.

        Args:
            ou_dn: OU distinguished name to move
            new_parent_dn: New parent OU distinguished name

        Returns:
            List of MCP content objects with result
        """
        try:
            # Validate DNs (well formed and confined to base_dn) before any LDAP call
            try:
                ou_dn = self._confined_dn(ou_dn, allow_base=False)
                new_parent_dn = self._confined_dn(new_parent_dn)
                if validation.is_dn_under(new_parent_dn, ou_dn):
                    raise ValidationError("new_parent_dn must not be the OU itself or beneath it")
            except ValidationError as exc:
                return self._dn_error("move_ou", exc, ou_dn=ou_dn, new_parent_dn=new_parent_dn)

            # Check if OU exists
            existing_ou = self.ldap.search(
                search_base=ou_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["name"],
                search_scope=ldap3.BASE,
            )

            if not existing_ou:
                return self._format_response(
                    {"success": False, "error": f"OU not found: {ou_dn}", "ou_dn": ou_dn}, "move_ou"
                )

            # Check if new parent exists
            parent_exists = self.ldap.search(
                search_base=new_parent_dn,
                search_filter="(|(objectClass=organizationalUnit)(objectClass=domain))",
                attributes=["name"],
                search_scope=ldap3.BASE,
            )

            if not parent_exists:
                return self._format_response(
                    {
                        "success": False,
                        "error": f"Parent OU not found: {new_parent_dn}",
                        "new_parent_dn": new_parent_dn,
                    },
                    "move_ou",
                )

            self.logger.info(f"Moving OU {ou_dn} to {new_parent_dn}")

            # Move OU
            success = self.ldap.move(ou_dn, new_parent_dn)

            if success:
                # Calculate new DN
                ou_name = existing_ou[0]["attributes"]["name"][0]
                try:
                    new_dn = validation.build_dn("OU", ou_name, new_parent_dn, self._base_dn())
                except ValidationError:
                    new_dn = (
                        f"OU={ou_name},{new_parent_dn}"  # move already done; report best effort
                    )

                log_ldap_operation("move_ou", ou_dn, True, f"Moved OU to: {new_dn}")

                return self._success_response(
                    "OU moved successfully",
                    {"old_dn": ou_dn, "new_dn": new_dn, "new_parent_dn": new_parent_dn},
                )
            else:
                raise Exception("Failed to move OU")

        except Exception as e:
            return self._handle_ldap_error(e, "move_ou", ou_dn)

    def get_ou_contents(
        self, ou_dn: str, object_types: Optional[List[str]] = None
    ) -> List[Content]:
        """
        Get contents of an OU (users, groups, computers, sub-OUs).

        Args:
            ou_dn: OU distinguished name
            object_types: Types of objects to include (optional: user, group, computer,
                organizationalUnit)

        Returns:
            List of MCP content objects with OU contents
        """
        try:
            # Validate DN (well formed and confined to base_dn) before any LDAP call
            try:
                ou_dn = self._confined_dn(ou_dn)
            except ValidationError as exc:
                return self._dn_error("get_ou_contents", exc, ou_dn=ou_dn)

            # Default object types
            if object_types is None:
                object_types = ["user", "group", "computer", "organizationalUnit"]

            # Build search filter
            filter_parts = []
            if "user" in object_types:
                filter_parts.append(f"(objectClass={self.ldap.ad_config.user_object_class})")
            if "group" in object_types:
                filter_parts.append(f"(objectClass={self.ldap.ad_config.group_object_class})")
            if "computer" in object_types:
                filter_parts.append(f"(objectClass={self.ldap.ad_config.computer_object_class})")
            if "organizationalUnit" in object_types:
                filter_parts.append("(objectClass=organizationalUnit)")

            if not filter_parts:
                return self._format_response(
                    {"success": False, "error": "No valid object types specified", "ou_dn": ou_dn},
                    "get_ou_contents",
                )

            search_filter = f"(|{''.join(filter_parts)})"

            self.logger.info(f"Getting contents of OU: {ou_dn}")

            # Perform search
            results, truncated, limit = self._capped_search(
                search_base=ou_dn,
                search_filter=search_filter,
                attributes=["objectClass", "sAMAccountName", "name", "displayName", "description"],
                search_scope=1,  # ONELEVEL equivalent
            )

            # Process results
            contents = []
            for entry in results:
                object_classes = entry["attributes"].get("objectClass", [])

                # Determine object type
                if "user" in object_classes and "computer" not in object_classes:
                    obj_type = "user"
                elif "group" in object_classes:
                    obj_type = "group"
                elif "computer" in object_classes:
                    obj_type = "computer"
                elif "organizationalUnit" in object_classes:
                    obj_type = "organizationalUnit"
                else:
                    obj_type = "unknown"

                content_info = {
                    "dn": entry["dn"],
                    "type": obj_type,
                    "name": self._get_attr_value(entry["attributes"], "name", "")
                    or self._get_attr_value(entry["attributes"], "sAMAccountName", ""),
                    "displayName": self._get_attr_value(entry["attributes"], "displayName", ""),
                    "description": self._get_attr_value(entry["attributes"], "description", ""),
                }

                contents.append(content_info)

            # Sort by type and name
            contents.sort(key=lambda x: (x["type"], x["name"]))

            log_ldap_operation("get_ou_contents", ou_dn, True, f"Retrieved {len(contents)} objects")

            # Count by type
            type_counts: Dict[str, int] = {}
            for obj in contents:
                obj_type = obj["type"]
                type_counts[obj_type] = type_counts.get(obj_type, 0) + 1

            return self._format_response(
                {
                    "ou_dn": ou_dn,
                    "contents": contents,
                    "total_count": len(contents),
                    "type_counts": type_counts,
                    "object_types": object_types,
                    **self._cap_metadata(truncated, limit),
                },
                "get_ou_contents",
            )

        except Exception as e:
            return self._handle_ldap_error(e, "get_ou_contents", ou_dn)

    def _calculate_ou_level(self, ou_dn: str, base_dn: str) -> int:
        """Calculate the level of an OU relative to base DN."""
        try:
            # Remove base DN from OU DN
            if ou_dn.lower().endswith(base_dn.lower()):
                relative_dn = ou_dn[: -len(base_dn)].rstrip(",")
                # Count OU components
                if not relative_dn:
                    return 0
                return len(
                    [part for part in relative_dn.split(",") if part.strip().startswith("OU=")]
                )
            return 0
        except (AttributeError, TypeError, ValueError) as exc:
            logger.debug("Could not calculate OU level for %r: %s", ou_dn, exc)
            return 0

    def _count_child_objects(self, ou_dn: str) -> int:
        """Count all child objects in an OU. LDAP errors propagate (never reported as 0)."""
        results = self.ldap.search(
            search_base=ou_dn,
            search_filter="(objectClass=*)",
            attributes=["objectClass"],  # DN is always returned separately, not as an attribute
            search_scope=1,  # ONELEVEL equivalent
        )
        return len(results)

    def _count_sub_ous(self, ou_dn: str) -> int:
        """Count sub-OUs in an OU. LDAP errors propagate (never reported as 0)."""
        results = self.ldap.search(
            search_base=ou_dn,
            search_filter="(objectClass=organizationalUnit)",
            attributes=["objectClass"],  # DN is always returned separately, not as an attribute
            search_scope=1,  # ONELEVEL equivalent
        )
        return len(results)

    def _parse_gp_link(self, gp_link: str) -> List[Dict[str, Any]]:
        """Parse GP Link attribute to extract linked GPOs."""
        try:
            gpos = []
            # GP Link format: [LDAP://cn={GUID},cn=policies,cn=system,DC=domain;0]
            parts = gp_link.split("[")
            for part in parts[1:]:  # Skip first empty part
                if ";" in part:
                    gpo_path, options = part.split(";", 1)
                    options = options.rstrip("]")

                    # Extract GUID from path
                    gpo_guid = ""
                    if "cn={" in gpo_path and "}" in gpo_path:
                        start = gpo_path.find("{") + 1
                        end = gpo_path.find("}")
                        gpo_guid = gpo_path[start:end]

                    gpos.append(
                        {
                            "path": gpo_path,
                            "guid": gpo_guid,
                            "options": int(options) if options.isdigit() else 0,
                            "enabled": int(options) == 0 if options.isdigit() else True,
                        }
                    )

            return gpos
        except (AttributeError, TypeError, ValueError, IndexError) as exc:
            logger.warning("Could not parse gPLink value: %s", exc)
            return []

    def _delete_ou_contents(self, ou_dn: str) -> None:
        """Recursively delete all contents of an OU.

        Raises on any listing or child-delete failure (naming the failed DN) so the caller
        never reports success for a partially emptied OU.
        """
        # Get all child objects (a listing failure propagates)
        results = self.ldap.search(
            search_base=ou_dn,
            search_filter="(objectClass=*)",
            attributes=["objectClass"],
            search_scope=1,  # ONELEVEL equivalent
        )

        # Delete in reverse order (deepest first)
        for entry in reversed(results):
            child_dn = entry["dn"]
            object_classes = entry["attributes"].get("objectClass", [])

            # If it's an OU, recursively delete its contents first
            if "organizationalUnit" in object_classes:
                self._delete_ou_contents(child_dn)

            # Delete the object
            try:
                deleted = self.ldap.delete(child_dn)
            except Exception as e:
                raise Exception(f"Failed to delete child object {child_dn}: {e}") from e
            if not deleted:
                raise Exception(f"Failed to delete child object {child_dn}")

    # Alias methods for backward compatibility
    def list_organizational_units(
        self,
        parent_ou: Optional[str] = None,
        filter_criteria: Optional[str] = None,
        attributes: Optional[List[str]] = None,
        recursive: bool = True,
    ) -> List[Content]:
        """Alias for list_ous method."""
        return self.list_ous(parent_ou, filter_criteria, attributes, recursive)

    def get_organizational_unit(
        self, ou_dn: str, attributes: Optional[List[str]] = None
    ) -> List[Content]:
        """Alias for get_ou method."""
        return self.get_ou(ou_dn, attributes)

    def create_organizational_unit(
        self,
        name: str,
        parent_ou: Optional[str] = None,
        parent_dn: Optional[str] = None,
        description: Optional[str] = None,
        manager_dn: Optional[str] = None,
        **kwargs: Any,
    ) -> List[Content]:
        """Alias for create_ou method."""
        # Handle both parameter names for backward compatibility
        if parent_dn is not None:
            parent_ou = parent_dn
        if manager_dn is not None:
            kwargs["managed_by"] = manager_dn
        return self.create_ou(name, parent_ou, description, **kwargs)

    def modify_organizational_unit(self, ou_dn: str, attributes: Dict[str, Any]) -> List[Content]:
        """Alias for modify_ou method."""
        return self.modify_ou(ou_dn, attributes)

    def delete_organizational_unit(self, ou_dn: str, force: bool = False) -> List[Content]:
        """Alias for delete_ou method."""
        return self.delete_ou(ou_dn, force)

    def move_organizational_unit(
        self,
        ou_dn: Optional[str] = None,
        source_dn: Optional[str] = None,
        new_parent_dn: Optional[str] = None,
        destination_parent_dn: Optional[str] = None,
        target_parent_dn: Optional[str] = None,
    ) -> List[Content]:
        """Alias for move_ou method."""
        # Handle both parameter names for backward compatibility
        if source_dn is not None:
            ou_dn = source_dn
        if destination_parent_dn is not None:
            new_parent_dn = destination_parent_dn
        if target_parent_dn is not None:
            new_parent_dn = target_parent_dn
        # Missing DNs are rejected by move_ou's own validation (structured error), so the
        # Optional values are deliberately forwarded rather than pre-checked here.
        return self.move_ou(cast(str, ou_dn), cast(str, new_parent_dn))

    # Convenience accessors
    def get_ou_children(self, ou_dn: str) -> List[Content]:
        """Get child objects of an OU."""
        return self.get_ou_contents(ou_dn)

    def get_ou_statistics(self, ou_dn: str) -> List[Content]:
        """Get statistics for an OU."""
        try:
            # get_ou_contents returns List[Content], parse the JSON response
            contents_response = self.get_ou_contents(ou_dn)
            if not contents_response or len(contents_response) == 0:
                return self._format_response(
                    {"success": False, "error": "OU contents not found", "ou_dn": ou_dn},
                    "get_ou_statistics",
                )

            import json

            contents = json.loads(contents_response[0].text)

            if not contents.get("success", True):
                return self._format_response(
                    {
                        "success": False,
                        "error": contents.get("error", "Unknown error"),
                        "ou_dn": ou_dn,
                    },
                    "get_ou_statistics",
                )

            # Keys follow the get_ou_contents payload: total_count and type_counts by type.
            type_counts = contents.get("type_counts", {})
            stats = {
                "ou_dn": ou_dn,
                "total_objects": contents.get("total_count", 0),
                "users": type_counts.get("user", 0),
                "groups": type_counts.get("group", 0),
                "computers": type_counts.get("computer", 0),
                "sub_ous": type_counts.get("organizationalUnit", 0),
                "truncated": contents.get("truncated", False),
                "result_limit": contents.get("result_limit"),
            }

            return self._format_response(stats, "get_ou_statistics")

        except Exception as e:
            return self._handle_ldap_error(e, "get_ou_statistics", ou_dn)

    # Helper methods that tests expect
    def _validate_ou_dn(self, ou_dn: str) -> bool:
        """Validate if DN is a proper OU DN."""
        return ou_dn.upper().startswith("OU=") and "DC=" in ou_dn.upper()

    def _extract_ou_name(self, ou_dn: str) -> str:
        """Extract OU name from DN."""
        if ou_dn.upper().startswith("OU="):
            return ou_dn.split(",")[0][3:]  # Remove 'OU=' prefix
        return ""  # Return empty string for non-OU DNs

    def _detect_object_type(self, object_classes: List[str]) -> str:
        """Detect object type from objectClass attributes."""
        classes = [cls.lower() for cls in object_classes]
        if "computer" in classes:
            return "computer"
        elif "user" in classes:
            return "user"
        elif "group" in classes:
            return "group"
        elif "organizationalunit" in classes:
            return "organizational_unit"
        else:
            return "unknown"

    def get_schema_info(self) -> Dict[str, Any]:
        """Get schema information for OU operations."""
        return {
            "operations": [
                "list_ous",
                "get_ou",
                "create_ou",
                "modify_ou",
                "delete_ou",
                "move_ou",
                "get_ou_contents",
                "list_organizational_units",
            ],
            "ou_attributes": [
                "name",
                "description",
                "managedBy",
                "gPLink",
                "gPOptions",
                "streetAddress",
                "l",
                "st",
                "postalCode",
                "c",
            ],
            "supported_child_types": ["user", "group", "computer", "organizationalUnit"],
            "required_permissions": [
                "Create OU Objects",
                "Delete OU Objects",
                "Modify OU Attributes",
                "Manage OU Contents",
            ],
            "delegation_permissions": ["Full Control", "Read", "Write", "Create All Child Objects"],
        }
