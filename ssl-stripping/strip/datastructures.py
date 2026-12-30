from dataclasses import dataclass

@dataclass(frozen=True)
class SocketData:
    ip: str
    port: int

    def __str__(self) -> str:
        return f"{self.ip}:{self.port}"

@dataclass
class Connection:
    victim: SocketData
    server: SocketData
    seq_to_victim: int # Sequence number from us to victim,
    seq_from_victim: int # Sequence number from victim to us

    def __str__(self) -> str:
        return f"{self.victim} <-> {self.server}"