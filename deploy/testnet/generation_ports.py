"""Host endpoints published by a generated testnet.

A generation may share a host with other networks, so the generator shifts its host loopback ports with --port-offset.  Tools that act on a generation
derive the ports from the generation's own compose.yaml instead of assuming the public testnet's defaults.  An environment variable is accepted only
when it names the derived address; one naming another network is refused rather than used or silently overridden.  A generation whose published port
cannot be read stops with a clear message.
"""
import json
import os
import re
from pathlib import Path

SERVICES = {
    'rpc': {'container': 8545, 'label': 'JSON-RPC gateway', 'name': 'gateway', 'env': 'TN_PUBLIC_RPC', 'use': 'read or fund through'},
    'faucet': {'container': 8080, 'label': 'faucet', 'name': 'faucet', 'env': 'TN_FAUCET', 'use': 'fund from'},
    'prometheus': {'container': 9090, 'label': 'Prometheus', 'name': 'Prometheus', 'env': 'TN_PROMETHEUS', 'use': 'read metrics from'},
}


def published_port_in(compose, service, source='compose.yaml'):
    """The loopback host address for SERVICE's expected container port in a decoded Compose file."""
    spec = SERVICES[service]
    raw = None
    if isinstance(compose, dict):
        services = compose.get('services')
        if isinstance(services, dict):
            entry = services.get(service)
            if isinstance(entry, dict):
                raw = entry.get('ports')
    count = len(raw) if isinstance(raw, list) else 0
    shown = raw if raw is not None else []
    match = None
    if isinstance(raw, list) and len(raw) == 1 and isinstance(raw[0], str):
        match = re.fullmatch(rf'127\.0\.0\.1:([1-9][0-9]{{0,4}}):{spec["container"]}', raw[0])
    if match is None or not 1 <= int(match.group(1)) <= 65535:
        raise RuntimeError(f'{source} publishes {count} {spec["label"]} ports {shown!r}: refusing a run whose {spec["name"]} is unknown '
                           f'(expected one complete 127.0.0.1:<1-65535>:{spec["container"]} TCP mapping)')
    return f'127.0.0.1:{int(match.group(1))}'


def published_port(generation, service):
    """The 127.0.0.1 host address on which GENERATION publishes SERVICE's container port, read from its JSON compose.yaml."""
    spec = SERVICES[service]
    generation = Path(generation)
    compose = generation / 'compose.yaml'
    if not compose.is_file():
        raise RuntimeError(f'{generation.name}/compose.yaml is missing: the generation\'s {spec["name"]} port cannot be derived')
    try:
        config = json.loads(compose.read_text())
    except (OSError, ValueError) as error:
        raise RuntimeError(f'{generation.name}/compose.yaml cannot be read as JSON ({error}): publishes 0 {spec["label"]} ports: '
                           f'refusing a run whose {spec["name"]} is unknown')
    return published_port_in(config, service, f'{generation.name}/compose.yaml')


def same_address(given, address):
    """Whether a configured address names ADDRESS, with an optional http(s) scheme and trailing slash."""
    value = given.strip()
    for prefix in ('http://', 'https://'):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    return value.rstrip('/') == address


def resolve_port(generation, service, environ=None):
    """The host address for SERVICE in GENERATION, refusing an environment variable that names another network's address."""
    address = published_port(generation, service)
    spec = SERVICES[service]
    env = os.environ if environ is None else environ
    variable = spec['env']
    given = env.get(variable) if variable else None
    if given and not same_address(given, address):
        raise RuntimeError(f'{variable}={given!r} is not the generation\'s own {spec["name"]} {address!r}: refusing a run that would '
                           f'{spec["use"]} another generation\'s network')
    return address


def resolve(generation, services=('rpc', 'faucet'), environ=None):
    """{service: host address} for the requested endpoints of GENERATION."""
    return {service: resolve_port(generation, service, environ) for service in services}


def published_gateway(generation):
    return published_port(generation, 'rpc')
