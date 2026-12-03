"""Public contract tests for the network policy authorizer."""

from __future__ import annotations

import pytest

from netpol import (
    advance_flow,
    authorize_flow,
    evaluate_direction,
    open_flow,
    parse_labels,
    parse_policies,
    parse_selector,
    port_matches,
    selector_matches,
)

POD = {"namespace": "payments", "labels": {"app": "api", "tier": "prod"}, "namespaceLabels": {"team": "payments"}}
PEER = {"namespace": "web", "labels": {"app": "web"}, "namespaceLabels": {"team": "web"}}


def policy_doc(**overrides):
    doc = {
        "name": "allow-web",
        "namespace": "payments",
        "podSelector": {"matchLabels": {"app": "api"}},
        "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"team": "web"}}}], "ports": [{"port": 443}]}],
    }
    doc.update(overrides)
    return doc


def test_labels_and_selector_shape() -> None:
    labels = parse_labels({"app": "api", "team.example.com/tier": "prod"})
    assert labels == {"app": "api", "team.example.com/tier": "prod"}
    assert parse_labels({"k": ""}) == {"k": ""}
    with pytest.raises(ValueError):
        parse_labels({"k": "v" * 64})
    with pytest.raises(ValueError):
        parse_labels({"K": "v"})
    with pytest.raises(ValueError):
        parse_labels({"k": "-v"})
    with pytest.raises(ValueError):
        parse_selector({"matchExpressions": [{"key": "app", "operator": "Exists", "values": ["x"]}]})
    with pytest.raises(ValueError):
        parse_selector({"matchExpressions": [{"key": "app", "operator": "In", "values": []}]})
    with pytest.raises(ValueError):
        parse_selector({"matchLabels": {"app": ""}})


def test_expression_semantics() -> None:
    labels = {"app": "api", "tier": "prod"}
    assert selector_matches({"matchLabels": {"app": "api"}}, labels) is True
    assert selector_matches({"matchLabels": {"app": "web"}}, labels) is False
    assert selector_matches({"matchExpressions": [{"key": "tier", "operator": "In", "values": ["prod", "stage"]}]}, labels) is True
    assert selector_matches({"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["dev"]}]}, labels) is True
    assert selector_matches({"matchExpressions": [{"key": "zone", "operator": "NotIn", "values": ["dev"]}]}, labels) is True
    assert selector_matches({"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["prod"]}]}, labels) is False
    assert selector_matches({"matchExpressions": [{"key": "app", "operator": "Exists"}]}, labels) is True
    assert selector_matches({"matchExpressions": [{"key": "zone", "operator": "DoesNotExist"}]}, labels) is True
    assert selector_matches({}, {}) is True


def test_policy_documents() -> None:
    policies = parse_policies([policy_doc()])
    assert policies[0]["policyTypes"] == ["Ingress"]
    assert policies[0]["ingress"][0]["ports"][0] == {"port": 443, "protocol": "TCP"}
    egress_only = {"name": "egress-only", "namespace": "payments", "podSelector": {}, "egress": [{"to": []}]}
    assert parse_policies([egress_only])[0]["policyTypes"] == ["Ingress", "Egress"]
    with pytest.raises(ValueError):
        parse_policies([policy_doc(), policy_doc()])
    with pytest.raises(ValueError):
        parse_policies([policy_doc(policyTypes=["Ingress"], egress=[])])
    with pytest.raises(ValueError):
        parse_policies([policy_doc(policyTypes=["Ingress", "Ingress"])])
    with pytest.raises(ValueError):
        parse_policies([dict(policy_doc(), selector={"app": "api"})])


def test_port_matching() -> None:
    assert port_matches({"port": 443}, {"port": 443}) is True
    assert port_matches({"port": 8000, "endPort": 8010}, {"port": 8000}) is True
    assert port_matches({"port": 8000, "endPort": 8010}, {"port": 8010}) is True
    assert port_matches({"port": 8000, "endPort": 8010}, {"port": 8011}) is False
    assert port_matches({"port": 53, "protocol": "UDP"}, {"port": 53}) is False
    assert port_matches({"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "UDP"}) is True
    assert port_matches({"port": "http"}, {"port": "http"}) is True
    assert port_matches({"port": "http"}, {"port": 8080}) is False
    assert port_matches(None, {"port": 22}) is True
    with pytest.raises(ValueError):
        port_matches({"port": "http", "endPort": 8080}, {"port": "http"})


def test_flow_stages() -> None:
    spec = {
        "policies": [policy_doc()],
        "pod": POD,
        "peer": PEER,
        "port": {"port": 443},
    }
    session = open_flow(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_flow(session, "selected")
    parsed = advance_flow(session, "parsed")
    assert parsed["stage"] == "parsed"
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_flow(parsed, "parsed")
    with pytest.raises(ValueError):
        advance_flow(parsed, "peered")
    selected = advance_flow(parsed, "selected")
    assert selected["selected"] == [0]
    peered = advance_flow(selected, "peered")
    decided = advance_flow(peered, "decided")
    expected = {"allowed": True, "isolated": True, "policy": "allow-web", "direction": "Ingress"}
    assert decided["result"] == expected
    assert authorize_flow(spec) == expected
    assert evaluate_direction(parse_policies([policy_doc()]), "Ingress", POD, PEER, {"port": 443})["allowed"] is True