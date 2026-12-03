"""Network policy: label selectors, namespaced policies and the five stage
connection authorizer.

A flow walks ``received -> parsed -> selected -> peered -> decided``.
"""

from __future__ import annotations

import copy

STAGES = ("received", "parsed", "selected", "peered", "decided")
DIRECTIONS = ("Ingress", "Egress")
PROTOCOLS = ("TCP", "UDP", "SCTP")
OPERATORS = ("In", "NotIn", "Exists", "DoesNotExist")
MAX_POLICIES = 32
MAX_RULES = 16
MAX_PEERS = 16
MAX_EXPRESSIONS = 8
MAX_LABELS = 32

_LOWER = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"
_ALNUM = set(_LOWER + _DIGITS)
_LABEL_CHARS = set(_LOWER + _DIGITS + "-_.")
_NAME_CHARS = set(_LOWER + _DIGITS + "-")
_PREFIX_CHARS = set(_LOWER + _DIGITS + "-.")
_PORT_NAME_CHARS = set(_LOWER + _DIGITS + "-")


def _label_value(text):
    """Validate one label value, empty values included."""
    if not isinstance(text, str) or len(text) > 63:
        raise ValueError("label values hold up to sixty three characters")
    if text:
        if text[0] not in _ALNUM or text[-1] not in _ALNUM:
            raise ValueError("label values start and end with a letter or digit")
        if any(char not in _LABEL_CHARS for char in text):
            raise ValueError("label values allow lowercase letters, digits, dash, underscore and dot")
    return text


def _label_key(text):
    """Validate one label key with its optional dns prefix."""
    if not isinstance(text, str) or not text or len(text) > 317:
        raise ValueError("label keys are non empty")
    prefix, separator, name = text.rpartition("/")
    if separator:
        if "/" in prefix:
            raise ValueError("label key prefixes carry at most one slash")
        if not 1 <= len(prefix) <= 253:
            raise ValueError("label key prefixes hold up to two hundred and fifty three characters")
        for piece in prefix.split("."):
            if not 1 <= len(piece) <= 63:
                raise ValueError("label key prefix pieces hold one to sixty three characters")
            if piece[0] == "-" or piece[-1] == "-":
                raise ValueError("label key prefix pieces cannot start or end with a dash")
            if any(char not in _PREFIX_CHARS for char in piece):
                raise ValueError("label key prefixes allow lowercase letters, digits, dash and dot")
    else:
        name = text
    if not 1 <= len(name) <= 63:
        raise ValueError("label key names hold one to sixty three characters")
    if name[0] not in _ALNUM or name[-1] not in _ALNUM:
        raise ValueError("label key names start and end with a letter or digit")
    if any(char not in _LABEL_CHARS for char in name):
        raise ValueError("label key names allow lowercase letters, digits, dash, underscore and dot")
    return text


def parse_labels(data):
    """Validate a label mapping and return a shallow copy of it."""
    if not isinstance(data, dict) or len(data) > MAX_LABELS:
        raise ValueError("labels are a mapping of at most thirty two entries")
    out = {}
    for key, value in data.items():
        _label_key(key)
        _label_value(value)
        out[key] = value
    return out


def parse_selector(selector):
    """Validate one label selector and return its normalized form."""
    if not isinstance(selector, dict) or set(selector) - {"matchLabels", "matchExpressions"}:
        raise ValueError("a selector holds matchLabels, matchExpressions or both")
    match_labels = selector.get("matchLabels", {})
    if not isinstance(match_labels, dict) or len(match_labels) > 16:
        raise ValueError("matchLabels is a mapping of at most sixteen entries")
    for key, value in match_labels.items():
        _label_key(key)
        if not _label_value(value):
            raise ValueError("matchLabels values are non empty")
    raw_expressions = selector.get("matchExpressions", [])
    if not isinstance(raw_expressions, (list, tuple)) or len(raw_expressions) > MAX_EXPRESSIONS:
        raise ValueError("matchExpressions is a list of at most eight entries")
    expressions = []
    for raw in raw_expressions:
        if not isinstance(raw, dict) or set(raw) - {"key", "operator", "values"}:
            raise ValueError("an expression holds key, operator and optional values")
        if "key" not in raw or "operator" not in raw:
            raise ValueError("an expression needs a key and an operator")
        _label_key(raw["key"])
        operator = raw["operator"]
        if operator not in OPERATORS:
            raise ValueError("unknown selector operator")
        values = raw.get("values")
        if operator in ("Exists", "DoesNotExist"):
            if "values" in raw:
                raise ValueError("Exists and DoesNotExist expressions carry no values")
            expressions.append({"key": raw["key"], "operator": operator})
            continue
        if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= MAX_EXPRESSIONS:
            raise ValueError("In and NotIn hold one to eight values")
        checked = []
        for value in values:
            if not _label_value(value):
                raise ValueError("expression values are non empty")
            checked.append(value)
        expressions.append({"key": raw["key"], "operator": operator, "values": checked})
    return {"matchLabels": dict(match_labels), "matchExpressions": expressions}


def selector_matches(selector, labels):
    """Report whether a label set satisfies a selector, all parts being required."""
    parsed = parse_selector(selector)
    for key, value in parsed["matchLabels"].items():
        if labels.get(key) != value:
            return False
    for expression in parsed["matchExpressions"]:
        key = expression["key"]
        operator = expression["operator"]
        if operator == "Exists":
            if key not in labels:
                return False
        elif operator == "DoesNotExist":
            if key in labels:
                return False
        elif operator == "In":
            if key not in labels or labels[key] not in expression["values"]:
                return False
        else:
            # NotIn is a value constraint: a missing key trivially satisfies
            # it (the absence is not a violation); only a present key whose
            # value sits in the forbidden set fails the selector.
            if key in labels and labels[key] in expression["values"]:
                return False
    return True


def _name(text):
    """Validate a namespace or policy name."""
    if not isinstance(text, str) or not 1 <= len(text) <= 63:
        raise ValueError("names hold one to sixty three characters")
    if text[0] not in _ALNUM or text[-1] not in _ALNUM:
        raise ValueError("names start and end with a lowercase letter or digit")
    if any(char not in _NAME_CHARS for char in text):
        raise ValueError("names allow lowercase letters, digits and dashes")
    return text


def _port_number(value):
    """Validate a numeric port or a named port."""
    if isinstance(value, bool):
        raise ValueError("a port is a number or a service name")
    if isinstance(value, int):
        if not 1 <= value <= 65535:
            raise ValueError("numeric ports run from one to sixty five thousand five hundred and thirty five")
        return value
    if isinstance(value, str):
        if not 1 <= len(value) <= 15:
            raise ValueError("named ports hold one to fifteen characters")
        if not any(char.isalpha() for char in value):
            raise ValueError("named ports carry at least one letter")
        if value[0] == "-" or value[-1] == "-":
            raise ValueError("named ports cannot start or end with a dash")
        if any(char not in _PORT_NAME_CHARS for char in value):
            raise ValueError("named ports allow lowercase letters, digits and dashes")
        return value
    raise ValueError("a port is a number or a service name")


def _parse_port(raw):
    """Validate one rule port entry with its optional range."""
    if not isinstance(raw, dict) or "port" not in raw or set(raw) - {"port", "protocol", "endPort"}:
        raise ValueError("a rule port holds port, protocol and optional endPort")
    protocol = raw.get("protocol", "TCP")
    if protocol not in PROTOCOLS:
        raise ValueError("unknown protocol")
    port = _port_number(raw["port"])
    out = {"port": port, "protocol": protocol}
    if "endPort" in raw:
        end = raw["endPort"]
        if isinstance(end, bool) or not isinstance(end, int):
            raise ValueError("endPort is a number")
        if not isinstance(port, int):
            raise ValueError("a named port cannot carry a range")
        if not port <= end <= 65535:
            raise ValueError("endPort closes the range above the port")
        out["endPort"] = end
    return out


def _parse_conn(raw):
    """Validate one connection port request."""
    if not isinstance(raw, dict) or "port" not in raw or set(raw) - {"port", "protocol"}:
        raise ValueError("a connection carries exactly port and an optional protocol")
    protocol = raw.get("protocol", "TCP")
    if protocol not in PROTOCOLS:
        raise ValueError("unknown protocol")
    return {"port": _port_number(raw["port"]), "protocol": protocol}


def port_matches(rule_port, connection):
    """Report whether one connection port falls inside one rule port."""
    spec = _parse_port(rule_port) if rule_port is not None else None
    conn = _parse_conn(connection)
    if spec is None:
        return True
    if spec["protocol"] != conn["protocol"]:
        return False
    wanted = spec["port"]
    actual = conn["port"]
    if isinstance(wanted, str):
        return isinstance(actual, str) and actual == wanted
    if isinstance(actual, str):
        return False
    upper = spec.get("endPort", wanted)
    return wanted <= actual <= upper


def _parse_peer(raw):
    """Validate one peer selector inside a rule."""
    if not isinstance(raw, dict) or set(raw) - {"namespaceSelector", "podSelector"}:
        raise ValueError("a peer holds namespaceSelector, podSelector or both")
    out = {}
    for key in ("namespaceSelector", "podSelector"):
        if key in raw:
            out[key] = parse_selector(raw[key])
    return out


def _parse_rule(raw, direction):
    """Validate one ingress or egress rule."""
    peer_key = "from" if direction == "Ingress" else "to"
    if not isinstance(raw, dict) or set(raw) - {peer_key, "ports"}:
        raise ValueError("a rule holds %s and optional ports" % peer_key)
    peers = None
    if peer_key in raw:
        listed = raw[peer_key]
        if not isinstance(listed, (list, tuple)) or len(listed) > MAX_PEERS:
            raise ValueError("peers are a list of at most sixteen entries")
        # An explicit empty list is a real "no sources/destinations" set and
        # stays []; only an absent field leaves peers as None (all peers).
        peers = [_parse_peer(entry) for entry in listed]
    ports = None
    if "ports" in raw:
        listed = raw["ports"]
        if not isinstance(listed, (list, tuple)) or len(listed) > MAX_PEERS:
            raise ValueError("ports are a list of at most sixteen entries")
        ports = [_parse_port(entry) for entry in listed]
    return {"peers": peers, "ports": ports}


def _parse_policy(doc):
    """Validate one policy document."""
    if not isinstance(doc, dict) or not {"name", "namespace", "podSelector"} <= set(doc):
        raise ValueError("a policy needs a name, a namespace and a podSelector")
    if set(doc) - {"name", "namespace", "podSelector", "policyTypes", "ingress", "egress"}:
        raise ValueError("a policy carries no other fields")
    name = _name(doc["name"])
    namespace = _name(doc["namespace"])
    pod_selector = parse_selector(doc["podSelector"])
    declared = doc.get("policyTypes")
    if declared is None:
        # The type is not written in the document: reverse-derive it from
        # the rule sections. Ingress is always the base half; as soon as an
        # egress rule appears, Egress is activated alongside it. Without this
        # inference an egress-only policy would leave its egress half decorative.
        types = ["Ingress"]
        egress_rules = doc.get("egress")
        if isinstance(egress_rules, (list, tuple)) and egress_rules:
            types.append("Egress")
    else:
        if not isinstance(declared, (list, tuple)) or not 1 <= len(declared) <= 2:
            raise ValueError("policyTypes is a list of one or two directions")
        types = list(declared)
        if len(set(types)) != len(types) or any(entry not in DIRECTIONS for entry in types):
            raise ValueError("policyTypes repeats or names an unknown direction")
    rules = {}
    for direction in DIRECTIONS:
        key = direction.lower()
        if key in doc and direction not in types:
            raise ValueError("rules for a direction outside policyTypes are rejected")
        listed = doc.get(key, [])
        if not isinstance(listed, (list, tuple)) or len(listed) > MAX_RULES:
            raise ValueError("rules are a list of at most sixteen entries")
        rules[direction] = [_parse_rule(entry, direction) for entry in listed]
    return {
        "name": name,
        "namespace": namespace,
        "podSelector": pod_selector,
        "policyTypes": types,
        "ingress": rules["Ingress"],
        "egress": rules["Egress"],
    }


def parse_policies(docs):
    """Validate a list of policies, rejecting repeated names per namespace."""
    if not isinstance(docs, (list, tuple)) or len(docs) > MAX_POLICIES:
        raise ValueError("policies are a list of at most thirty two entries")
    seen = set()
    out = []
    for doc in docs:
        policy = _parse_policy(doc)
        key = (policy["namespace"], policy["name"])
        if key in seen:
            raise ValueError("policies must not repeat a name within a namespace")
        seen.add(key)
        out.append(policy)
    return out


def _parse_endpoint(raw, what):
    """Validate one pod endpoint with its namespace metadata."""
    if not isinstance(raw, dict) or set(raw) - {"namespace", "labels", "namespaceLabels"}:
        raise ValueError("%s carries namespace, labels and namespaceLabels" % what)
    if "namespace" not in raw:
        raise ValueError("%s needs a namespace" % what)
    return {
        "namespace": _name(raw["namespace"]),
        "labels": parse_labels(raw.get("labels", {})),
        "namespaceLabels": parse_labels(raw.get("namespaceLabels", {})),
    }


def _peer_matches(selector, pod, peer):
    """Report whether one peer selector reaches the remote endpoint."""
    has_namespace = "namespaceSelector" in selector
    if not has_namespace and "podSelector" not in selector:
        return True
    if has_namespace:
        if not selector_matches(selector["namespaceSelector"], peer["namespaceLabels"]):
            return False
    elif peer["namespace"] != pod["namespace"]:
        return False
    if "podSelector" in selector:
        if not selector_matches(selector["podSelector"], peer["labels"]):
            return False
    return True


def _peers_match(peers, pod, peer):
    """Report whether any listed peer reaches the remote endpoint."""
    if peers is None:
        return True
    for selector in peers:
        if _peer_matches(selector, pod, peer):
            return True
    return False


def _ports_match(ports, conn):
    """Report whether any listed port accepts the connection."""
    if ports is None:
        return True
    for spec in ports:
        if port_matches(spec, conn):
            return True
    return False


def _select(policies, direction, pod):
    """Return the indexes of policies that isolate this pod for a direction."""
    out = []
    for index, policy in enumerate(policies):
        if direction not in policy["policyTypes"]:
            continue
        if policy["namespace"] != pod["namespace"]:
            continue
        if not selector_matches(policy["podSelector"], pod["labels"]):
            continue
        out.append(index)
    return out


def evaluate_direction(policies, direction, pod, peer, port):
    """Decide one direction of one flow against a parsed policy list."""
    if not isinstance(policies, (list, tuple)):
        raise ValueError("policies are a list")
    if direction not in DIRECTIONS:
        raise ValueError("unknown direction")
    local = _parse_endpoint(pod, "pod")
    remote = _parse_endpoint(peer, "peer")
    conn = _parse_conn(port)
    selected = _select(policies, direction, local)
    if not selected:
        # Nothing isolates this container for the direction: default allow.
        return {"allowed": True, "isolated": False, "policy": None}
    for index in selected:
        policy = policies[index]
        for rule in policy[direction.lower()]:
            if not _peers_match(rule["peers"], local, remote):
                continue
            if not _ports_match(rule["ports"], conn):
                continue
            return {"allowed": True, "isolated": True, "policy": policy["name"]}
    return {"allowed": False, "isolated": True, "policy": None}


def open_flow(spec):
    """Open a flow session in the received stage, copying the spec."""
    if not isinstance(spec, dict):
        raise ValueError("a flow spec is a mapping")
    required = {"policies", "pod", "peer", "port"}
    if not required <= set(spec) or set(spec) - (required | {"direction"}):
        raise ValueError("a flow spec holds policies, pod, peer, port and an optional direction")
    direction = spec.get("direction", "Ingress")
    if direction not in DIRECTIONS:
        raise ValueError("unknown direction")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "direction": direction,
        "policies": None,
        "pod": None,
        "peer": None,
        "port": None,
        "selected": None,
        "decision": None,
        "result": None,
    }


def advance_flow(session, stage):
    """Move a flow exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live flow")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("flow stages advance one level at a time; skipping or repeating a stage is rejected")
    state = copy.deepcopy(session)
    if stage == "parsed":
        state["policies"] = parse_policies(state["spec"]["policies"])
        state["pod"] = _parse_endpoint(state["spec"]["pod"], "pod")
        state["peer"] = _parse_endpoint(state["spec"]["peer"], "peer")
        state["port"] = _parse_conn(state["spec"]["port"])
    elif stage == "selected":
        state["selected"] = _select(state["policies"], state["direction"], state["pod"])
    elif stage == "peered":
        state["decision"] = evaluate_direction(
            state["policies"], state["direction"], state["pod"], state["peer"], state["port"]
        )
    else:
        decision = state["decision"]
        state["result"] = {
            "allowed": decision["allowed"],
            "isolated": decision["isolated"],
            "policy": decision["policy"],
            "direction": state["direction"],
        }
    state["stage"] = stage
    return state


def authorize_flow(spec):
    """Run the whole flow pipeline and return its result."""
    session = open_flow(spec)
    for stage in STAGES[1:]:
        session = advance_flow(session, stage)
    return dict(session["result"])