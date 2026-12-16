"""FlareStrike scope controller.

--confirm-scope flag ke bina tool start nahi hoga. Har active action
is controller se guzarti hai. Target sirf IP ya CIDR ho sakta hai.
"""
import ipaddress
from dataclasses import dataclass, field

from rich.console import Console

console = Console()

MAX_HOSTS = 256


@dataclass
class Scope:
    target_ip: str
    confirmed: bool = False
    allowed: set = field(default_factory=set)
    network: object = None

    def _parse(self):
        net = ipaddress.ip_network(self.target_ip, strict=False)
        if net.num_addresses > MAX_HOSTS:
            raise ValueError(
                f"CIDR bohat bara hai ({net.num_addresses} addresses). "
                f"Max {MAX_HOSTS} addresses allowed hain, chhota range do."
            )
        return net

    def confirm(self) -> bool:
        if self.confirmed:
            return True
        try:
            net = self._parse()
        except ValueError as exc:
            console.print(f"[red]✗ Invalid target: {exc}[/red]")
            return False
        console.print(
            f"\n[bold yellow]SCOPE CONFIRMATION[/bold yellow]\n"
            f"Target: [cyan]{self.target_ip}[/cyan] ({net.num_addresses} address(es))\n"
            f"Kya tumhare paas is target par testing ki [bold]written authorization[/bold] hai?\n"
            f"Type exactly [green]YES-I-HAVE-AUTHORIZATION[/green] to continue: ",
            end="",
        )
        if input().strip() != "YES-I-HAVE-AUTHORIZATION":
            console.print("[red]✗ Authorization not confirmed. Aborting.[/red]")
            return False
        self.network = net
        self.allowed = {str(ip) for ip in net}
        self.confirmed = True
        console.print(f"[green]✓ Scope confirmed. Allowed: {len(self.allowed)} address(es).[/green]")
        return True

    def hosts(self) -> list:
        """Confirmed scope ke andar ke saare host IPs."""
        if not self.confirmed or self.network is None:
            return []
        if self.network.num_addresses == 1:
            return [str(self.network.network_address)]
        return [str(ip) for ip in self.network.hosts()] or [str(self.network.network_address)]

    def is_allowed(self, ip: str) -> bool:
        if not self.confirmed or self.network is None:
            return False
        try:
            if "/" in str(ip):
                return ipaddress.ip_network(ip, strict=False).subnet_of(self.network)
            return ipaddress.ip_address(ip) in self.network
        except ValueError:
            return False

    def assert_allowed(self, ip: str) -> None:
        if not self.is_allowed(ip):
            raise PermissionError(f"[SCOPE VIOLATION] {ip} is NOT in confirmed scope.")
