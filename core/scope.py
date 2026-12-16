"""
FlareStrike scope controller.
`--confirm-scope` flag ke bina tool start nahi hoga.
Har active action is controller se guzarti hai.
"""
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Optional
from rich.console import Console

console = Console()

@dataclass
class Scope:
    target_ip: str
    confirmed: bool = False
    allowed: set = field(default_factory=set)

    def confirm(self) -> bool:
        if self.confirmed:
            return True
        console.print(
            f"\n[bold yellow]SCOPE CONFIRMATION[/bold yellow]\n"
            f"Target IP: [cyan]{self.target_ip}[/cyan]\n"
            f"Kya tumhare paas is target par testing ki [bold]written authorization[/bold] hai?\n"
            f"Type exactly [green]YES-I-HAVE-AUTHORIZATION[/green] to continue: ",
            end=""
        )
        answer = input().strip()
        if answer == "YES-I-HAVE-AUTHORIZATION":
            self.confirmed = True
            try:
                net = ipaddress.ip_network(self.target_ip, strict=False)
                for ip in net:
                    self.allowed.add(str(ip))
                    if net.num_addresses > 1024:
                        break  # safety cap
            except ValueError:
                self.allowed.add(self.target_ip)
            console.print(f"[green]✓ Scope confirmed. Allowed: {len(self.allowed)} address(es).[/green]")
            return True
        console.print("[red]✗ Authorization not confirmed. Aborting.[/red]")
        return False

    def is_allowed(self, ip: str) -> bool:
        if not self.confirmed:
            return False
        if ip in self.allowed:
            return True
        try:
            target = ipaddress.ip_address(ip)
            for entry in self.allowed:
                if target in ipaddress.ip_network(entry, strict=False):
                    return True
        except ValueError:
            pass
        return False

    def assert_allowed(self, ip: str) -> None:
        if not self.is_allowed(ip):
            raise PermissionError(f"[SCOPE VIOLATION] {ip} is NOT in confirmed scope.")