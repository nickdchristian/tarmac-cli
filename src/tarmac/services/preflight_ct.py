"""Preflight checks for setting up AWS Control Tower and enrolling accounts in it."""

import logging
from typing import Any

from botocore.exceptions import ClientError

from ..core.aws_client import AwsSessionManager
from ..core.config_loader import ConfigBundle
from ..core.exceptions import AWS_ERRORS, aws_error_message
from ..core.models import PreflightCheckResult, PreflightCheckStatus
from ..core.org_accounts import is_active, iter_accounts

logger = logging.getLogger(__name__)

CONTROL_TOWER_PREFIX = "aws-controltower"
SECURITY_SERVICE_PRINCIPALS = (
    "guardduty.amazonaws.com",
    "securityhub.amazonaws.com",
    "inspector2.amazonaws.com",
    "access-analyzer.amazonaws.com",
    "iam.amazonaws.com",
)


class ControlTowerChecks:
    """What Control Tower needs before setup, and what blocks enrolling an account."""

    session_mgr: AwsSessionManager
    bundle: ConfigBundle

    def governed_regions(self) -> list[str]:
        org = self.bundle.org.organization
        return list(dict.fromkeys([org.primary_region, *org.additional_regions]))

    def existing_landing_zone(self) -> dict[str, Any] | None:
        """The landing zone in the home Region, or None when there is none or it can't be read."""
        try:
            ct = self.session_mgr.get_client(
                "controltower", region_name=self.bundle.org.organization.primary_region
            )
            zones = ct.list_landing_zones().get("landingZones", [])
            if not zones:
                return None
            return ct.get_landing_zone(landingZoneIdentifier=zones[0]["arn"])["landingZone"]
        except AWS_ERRORS as e:
            logger.debug("Landing zone lookup: %s", e)
            return None

    def check_landing_zone(self, landing_zone: dict[str, Any] | None) -> PreflightCheckResult:
        home = self.bundle.org.organization.primary_region
        name, target = "Control Tower Landing Zone", f"Home Region {home}"
        if landing_zone is None:
            return PreflightCheckResult(
                name=name,
                target=target,
                status=PreflightCheckStatus.INFO,
                live_value="None yet",
                action_required=(
                    f"Setup creates the landing zone in {home}. The home Region can't be changed afterwards; "
                    "confirm organization.primary_region before setup."
                ),
            )
        region = str(landing_zone.get("arn", "")).split(":")[3]
        if region != home:
            return PreflightCheckResult(
                name=name,
                target=target,
                status=PreflightCheckStatus.FAIL,
                live_value=f"Exists in {region}",
                action_required=f"Set organization.primary_region to '{region}', the landing zone's home Region.",
            )
        status = landing_zone.get("status", "UNKNOWN")
        return PreflightCheckResult(
            name=name,
            target=target,
            status=PreflightCheckStatus.PASS if status == "ACTIVE" else PreflightCheckStatus.WARN,
            live_value=f"Version {landing_zone.get('version', '?')}, {status}",
            action_required=None
            if status == "ACTIVE"
            else "Resolve the landing zone status in Control Tower first.",
        )

    def check_governed_regions(self) -> PreflightCheckResult:
        """Each governed Region must be enabled and reachable through its STS endpoint, or setup fails midway."""
        name, target = "Governed Regions", ", ".join(self.governed_regions())
        problems: list[str] = []
        try:
            account = self.session_mgr.get_client("account")
            for region in self.governed_regions():
                status = account.get_region_opt_status(RegionName=region)["RegionOptStatus"]
                if status not in ("ENABLED", "ENABLED_BY_DEFAULT"):
                    problems.append(f"{region} is {status}")
                    continue
                try:
                    self.session_mgr.get_client("sts", region_name=region).get_caller_identity()
                except ClientError as e:
                    problems.append(f"{region} STS endpoint: {aws_error_message(e)}")
        except AWS_ERRORS as e:
            logger.debug("Governed Regions check: %s", e)
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.INFO, live_value="Unavailable"
            )
        if not problems:
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.PASS, live_value="Enabled, STS active"
            )
        return PreflightCheckResult(
            name=name,
            target=target,
            status=PreflightCheckStatus.FAIL,
            live_value="; ".join(problems),
            action_required=(
                "Enable each Region (Account settings, AWS Regions) and activate its STS endpoint "
                "(IAM, Account settings) before setup."
            ),
        )

    def check_config_trusted_access(self) -> PreflightCheckResult:
        """Control Tower setup refuses an organization with AWS Config trusted access enabled."""
        name, target = "AWS Config Trusted Access", "Organizations"
        try:
            org = self.session_mgr.get_client("organizations")
            enabled = {
                s["ServicePrincipal"]
                for page in org.get_paginator("list_aws_service_access_for_organization").paginate()
                for s in page.get("EnabledServicePrincipals", [])
            }
        except AWS_ERRORS as e:
            logger.debug("Config trusted access check: %s", e)
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.INFO, live_value="Unavailable"
            )
        if "config.amazonaws.com" not in enabled:
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.PASS, live_value="Not enabled"
            )
        return PreflightCheckResult(
            name=name,
            target=target,
            status=PreflightCheckStatus.FAIL,
            live_value="Enabled",
            action_required=(
                "Control Tower setup fails while it is on. Disable it: aws organizations "
                "disable-aws-service-access --service-principal config.amazonaws.com"
            ),
        )

    def check_organization_trails(self) -> PreflightCheckResult:
        """Control Tower creates its own organization trail; another one is a second, billed copy."""
        name, target = "Existing Organization Trails", "CloudTrail"
        try:
            cloudtrail = self.session_mgr.get_client(
                "cloudtrail", region_name=self.bundle.org.organization.primary_region
            )
            trails = cloudtrail.describe_trails(includeShadowTrails=True).get("trailList", [])
        except AWS_ERRORS as e:
            logger.debug("Organization trails check: %s", e)
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.INFO, live_value="Unavailable"
            )
        found = sorted({str(t.get("Name")) for t in trails if t.get("IsOrganizationTrail")})
        if not found:
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.PASS, live_value="None"
            )
        return PreflightCheckResult(
            name=name,
            target=target,
            status=PreflightCheckStatus.WARN,
            live_value=", ".join(found),
            action_required=(
                "Control Tower adds its own organization trail, so events would be recorded and billed twice. "
                "Delete this trail once Control Tower's trail delivers logs."
            ),
        )

    def _enrollment_blockers(self, account_id: str) -> list[str]:
        """Config resources and account trails that stop Control Tower from enrolling the account."""
        found: list[str] = []
        for region in self.governed_regions():
            config = self.session_mgr.get_member_client(account_id, "config", region_name=region)
            names = [
                r["name"]
                for r in config.describe_configuration_recorders().get("ConfigurationRecorders", [])
                if not r.get("servicePrincipal")
            ]
            names += [c["name"] for c in config.describe_delivery_channels().get("DeliveryChannels", [])]
            names += [
                a["ConfigurationAggregatorName"]
                for a in config.describe_configuration_aggregators().get("ConfigurationAggregators", [])
            ]
            names = [n for n in names if not n.startswith(CONTROL_TOWER_PREFIX)]
            if names:
                found.append(f"Config in {region} ({', '.join(names)})")
        cloudtrail = self.session_mgr.get_member_client(
            account_id, "cloudtrail", region_name=self.bundle.org.organization.primary_region
        )
        trails = [
            str(t.get("Name"))
            for t in cloudtrail.describe_trails(includeShadowTrails=True).get("trailList", [])
            if not t.get("IsOrganizationTrail") and not str(t.get("Name")).startswith(CONTROL_TOWER_PREFIX)
        ]
        if trails:
            found.append(f"trails {', '.join(trails)}")
        return found

    def check_member_accounts(self) -> PreflightCheckResult:
        """Declared accounts must have no Config resources or account trails of their own to be enrolled."""
        name, target = "Accounts Ready to Enroll", "Declared member accounts"
        declared = {a.name for a in self.bundle.accounts.accounts}
        problems: list[str] = []
        unreachable: list[str] = []
        try:
            org = self.session_mgr.get_client("organizations")
            management = self.session_mgr.get_caller_identity().get("Account")
            accounts = [
                a
                for a in iter_accounts(org)
                if a.get("Name") in declared and a.get("Id") != management and is_active(a)
            ]
        except AWS_ERRORS as e:
            logger.debug("Member accounts check: %s", e)
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.INFO, live_value="Unavailable"
            )
        for account in accounts:
            try:
                problems += [f"{account['Name']}: {p}" for p in self._enrollment_blockers(account["Id"])]
            except AWS_ERRORS as e:
                logger.debug("Enrollment blockers in %s: %s", account["Id"], e)
                unreachable.append(str(account["Name"]))
        if problems:
            return PreflightCheckResult(
                name=name,
                target=target,
                status=PreflightCheckStatus.FAIL,
                live_value="; ".join(problems),
                action_required=(
                    "Remove these Config recorders, delivery channels, aggregators and account trails before the "
                    "accounts are enrolled; Control Tower brings its own."
                ),
            )
        if unreachable:
            return PreflightCheckResult(
                name=name,
                target=target,
                status=PreflightCheckStatus.WARN,
                live_value=f"Not checked: {', '.join(unreachable)}",
                action_required=(
                    "Tarmac can't reach these accounts (no OrganizationAccountAccessRole). Check them by hand for "
                    "Config recorders, delivery channels, aggregators and account trails."
                ),
            )
        return PreflightCheckResult(
            name=name,
            target=target,
            status=PreflightCheckStatus.PASS,
            live_value=f"{len(accounts)} checked" if accounts else "None created yet",
        )

    def check_delegated_admins(self) -> PreflightCheckResult:
        """Security services delegated to another account would conflict with the configured audit account."""
        name, target = "Delegated Administrators", "Security services"
        audit = self.bundle.org.security_services.audit_account
        conflicts: list[str] = []
        try:
            org = self.session_mgr.get_client("organizations")
            for page in org.get_paginator("list_delegated_administrators").paginate():
                for admin in page.get("DelegatedAdministrators", []):
                    if admin.get("Name") == audit:
                        continue
                    services = org.get_paginator("list_delegated_services_for_account").paginate(
                        AccountId=admin["Id"]
                    )
                    conflicts += [
                        f"{s['ServicePrincipal'].split('.')[0]} -> {admin.get('Name')}"
                        for p in services
                        for s in p.get("DelegatedServices", [])
                        if s.get("ServicePrincipal") in SECURITY_SERVICE_PRINCIPALS
                    ]
        except AWS_ERRORS as e:
            logger.debug("Delegated administrators check: %s", e)
            return PreflightCheckResult(
                name=name, target=target, status=PreflightCheckStatus.INFO, live_value="Unavailable"
            )
        if not conflicts:
            return PreflightCheckResult(
                name=name,
                target=target,
                status=PreflightCheckStatus.PASS,
                live_value=f"None besides '{audit}'",
            )
        return PreflightCheckResult(
            name=name,
            target=target,
            status=PreflightCheckStatus.WARN,
            live_value=", ".join(conflicts),
            action_required=(
                f"Tarmac delegates these services to '{audit}'. Deregister the other delegated administrator, "
                "or set security_services.audit_account to it."
            ),
        )
