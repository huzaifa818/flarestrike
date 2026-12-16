"""Fail-closed IPv4 scope controller for FlareStrike."""

import ipaddress
from dataclasses import dataclass, field
from typing import Union

from rich.console import Console

console = Console()
MAX_SCOPE_ADDRESSES = 1024
Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass
class Scope:
    """An explicitly confirmed IPv4 address or bounded IPv4 network."""

    target_ip: str
    confirmed: bool = False
    max_addresses: int = MAX_SCOPE_ADDRESSES
    _network: Network = field(init=False, repr=False)

    def __post_init__(self) -> None:
        try:
            network = ipaddress.ip_network(self.target_ip.strip(), strict=False)
        except (AttributeError, ValueError) as exc:
            raise ValueError("Target must be a valid IPv4 address or CIDR network.") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError("Only IPv4 targets are currently supported.")
        if network.num_addresses > self.max_addresses:
            raise ValueError(
                f"Scope contains {network.num_addresses} addresses; the maximum is "
                f"{self.max_addresses}. Split the range into smaller, explicitly "
                "authorized networks."
            )
        self._network = network

    @property
    def network(self) -> ipaddress.IPv4Network:
        return self._network

    @property
    def target(self) -> str:
        """Canonical target text: plain IP for one host, CIDR otherwise."""
        if self.network.num_addresses == 1:
            return str(self.network.network_address)
        return self.network.with_prefixlen

    def confirm(self, input_fn=None) -> bool:
        """Ask the operator to confirm written authorization for this scope."""
        if self.confirmed:
            return True
        console.print(
            f"\n[bold yellow]SCOPE CONFIRMATION[/bold yellow]\n"
            f"Target: [cyan]{self.network.with_prefixlen}[/cyan]\n"
            f"Addresses in scope: [cyan]{self.network.num_addresses}[/cyan]\n"
            "Do you have written authorization to test this target?\n"
            "Type [green]y[/green] to continue \\[y/N]: ",
            end="",
        )
        read = input_fn or input
        try:
            answer = read().strip().lower()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[red]No interactive confirmation received. Aborting.[/red]")
            return False
        if answer not in ("y", "yes"):
            console.print("[red]Authorization not confirmed. Aborting.[/red]")
            return False
        self.confirmed = True
        console.print(
            f"[green]Scope confirmed: {self.network.with_prefixlen} "
            f"({self.network.num_addresses} address(es)).[/green]"
        )
        return True

    def is_allowed(self, value: str) -> bool:
        """Return whether an IPv4 host or subnet is fully inside confirmed scope."""
        if not self.confirmed or not isinstance(value, str):
            return False
        try:
            if "/" in value:
                candidate = ipaddress.ip_network(value.strip(), strict=False)
                return (
                    isinstance(candidate, ipaddress.IPv4Network)
                    and candidate.subnet_of(self.network)
                )
            address = ipaddress.ip_address(value.strip())
            return isinstance(address, ipaddress.IPv4Address) and address in self.network
        except ValueError:
            return False

    def assert_allowed(self, value: str) -> None:
        if not self.is_allowed(value):
            raise PermissionError(
                f"[SCOPE VIOLATION] {value!r} is not wholly inside confirmed scope "
                f"{self.network.with_prefixlen}."
            )
