"""Preflight checks for Control Tower setup and account enrollment."""

from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from tarmac.core.config_loader import ConfigBundle, load_all_configs
from tarmac.core.models import PreflightCheckStatus
from tarmac.services.preflight import PreflightService


@pytest.fixture
def bundle(sample_config_dir) -> ConfigBundle:
    loaded, errors = load_all_configs(sample_config_dir)
    assert loaded is not None
    assert not errors
    return loaded


def _service(bundle: ConfigBundle, client: Any) -> PreflightService:
    session = MagicMock()
    session.get_client.return_value = client
    session.get_member_client.return_value = client
    session.get_caller_identity.return_value = {"Account": "111111111111"}
    return PreflightService(session, bundle)


def _pages(client: MagicMock, pages: dict[str, list[dict[str, Any]]]) -> None:
    client.get_paginator.side_effect = lambda op: MagicMock(
        paginate=MagicMock(side_effect=lambda **_: pages.get(op, []))
    )


def test_no_landing_zone_flags_the_permanent_home_region(bundle):
    ct = MagicMock()
    ct.list_landing_zones.return_value = {"landingZones": []}
    service = _service(bundle, ct)

    assert service.existing_landing_zone() is None
    res = service.check_landing_zone(None)
    assert res.status == PreflightCheckStatus.INFO
    assert "can't be changed" in str(res.action_required)


def test_landing_zone_in_another_region_fails(bundle):
    zone = {"arn": "arn:aws:controltower:eu-west-1:111111111111:landingzone/LZ1", "status": "ACTIVE"}
    res = _service(bundle, MagicMock()).check_landing_zone(zone)
    assert res.status == PreflightCheckStatus.FAIL
    assert "'eu-west-1'" in str(res.action_required)


def test_active_landing_zone_in_home_region_passes(bundle):
    zone = {
        "arn": "arn:aws:controltower:us-east-2:111111111111:landingzone/LZ1",
        "status": "ACTIVE",
        "version": "4.0",
    }
    res = _service(bundle, MagicMock()).check_landing_zone(zone)
    assert res.status == PreflightCheckStatus.PASS
    assert res.live_value == "Version 4.0, ACTIVE"


def test_disabled_or_unreachable_regions_fail(bundle):
    bundle.org.organization.additional_regions = ["af-south-1", "eu-west-1"]
    client = MagicMock()
    client.get_region_opt_status.side_effect = lambda RegionName: {
        "RegionOptStatus": "DISABLED" if RegionName == "af-south-1" else "ENABLED_BY_DEFAULT"
    }
    client.get_caller_identity.side_effect = [
        {},
        ClientError({"Error": {"Code": "RegionDisabledException", "Message": "STS is not activated"}}, "Get"),
    ]
    res = _service(bundle, client).check_governed_regions()
    assert res.status == PreflightCheckStatus.FAIL
    assert "af-south-1 is DISABLED" in res.live_value
    assert "eu-west-1 STS endpoint: STS is not activated" in res.live_value


def test_config_trusted_access_blocks_setup(bundle):
    org = MagicMock()
    _pages(
        org,
        {
            "list_aws_service_access_for_organization": [
                {"EnabledServicePrincipals": [{"ServicePrincipal": "config.amazonaws.com"}]}
            ]
        },
    )
    assert _service(bundle, org).check_config_trusted_access().status == PreflightCheckStatus.FAIL


def test_existing_organization_trail_warns(bundle):
    cloudtrail = MagicMock()
    cloudtrail.describe_trails.return_value = {"trailList": [{"Name": "org", "IsOrganizationTrail": True}]}
    res = _service(bundle, cloudtrail).check_organization_trails()
    assert res.status == PreflightCheckStatus.WARN
    assert res.live_value == "org"


def test_member_account_config_and_trails_block_enrollment(bundle):
    client = MagicMock()
    _pages(
        client,
        {
            "list_accounts": [
                {
                    "Accounts": [
                        {"Id": "111111111111", "Name": "audit", "State": "ACTIVE"},
                        {"Id": "222222222222", "Name": "log-archive", "State": "ACTIVE"},
                        {"Id": "333333333333", "Name": "not-declared", "State": "ACTIVE"},
                    ]
                }
            ]
        },
    )
    client.describe_configuration_recorders.return_value = {
        "ConfigurationRecorders": [
            {"name": "default"},
            {"name": "aws-controltower-BaselineConfigRecorder"},
            {"name": "SecurityHubRecorder", "servicePrincipal": "securityhub.amazonaws.com"},
        ]
    }
    client.describe_delivery_channels.return_value = {"DeliveryChannels": []}
    client.describe_configuration_aggregators.return_value = {"ConfigurationAggregators": []}
    client.describe_trails.return_value = {
        "trailList": [{"Name": "local"}, {"Name": "org", "IsOrganizationTrail": True}]
    }

    res = _service(bundle, client).check_member_accounts()

    assert res.status == PreflightCheckStatus.FAIL
    assert res.live_value == "log-archive: Config in us-east-2 (default); log-archive: trails local"


def test_unreachable_member_account_warns(bundle):
    session = MagicMock()
    org = MagicMock()
    _pages(
        org, {"list_accounts": [{"Accounts": [{"Id": "222222222222", "Name": "audit", "State": "ACTIVE"}]}]}
    )
    session.get_client.return_value = org
    session.get_caller_identity.return_value = {"Account": "111111111111"}
    session.get_member_client.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "no"}}, "Assume"
    )

    res = PreflightService(session, bundle).check_member_accounts()

    assert res.status == PreflightCheckStatus.WARN
    assert res.live_value == "Not checked: audit"


def test_security_service_delegated_elsewhere_warns(bundle):
    org = MagicMock()
    _pages(
        org,
        {
            "list_delegated_administrators": [
                {
                    "DelegatedAdministrators": [
                        {"Id": "1", "Name": "audit"},
                        {"Id": "2", "Name": "old-security"},
                    ]
                }
            ],
            "list_delegated_services_for_account": [
                {
                    "DelegatedServices": [
                        {"ServicePrincipal": "guardduty.amazonaws.com"},
                        {"ServicePrincipal": "sso.amazonaws.com"},
                    ]
                }
            ],
        },
    )
    res = _service(bundle, org).check_delegated_admins()
    assert res.status == PreflightCheckStatus.WARN
    assert res.live_value == "guardduty -> old-security"


def test_existing_landing_zone_skips_setup_checks(bundle):
    service = PreflightService(MagicMock(), bundle)
    service.existing_landing_zone = MagicMock(
        return_value={"arn": "arn:aws:controltower:us-east-2:1:landingzone/LZ"}
    )
    mocks = {
        name: MagicMock(return_value=[] if name == "check_alternate_contacts" else MagicMock())
        for name in dir(service)
        if name.startswith("check_")
    }
    for name, mock in mocks.items():
        setattr(service, name, mock)
    service.run_all_checks()
    mocks["check_config_trusted_access"].assert_not_called()
    mocks["check_organization_trails"].assert_not_called()
