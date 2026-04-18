from enum import Enum
import socket


class PacketType(Enum):
    Register = 0
    Login = 1
    SendMessage = 2
    MessagePacket = 3
    ServerCertificate = 4
    SessionKeyExchange = 5
    CSRRequest = 6
    CertificateResponse = 7
    CertificateRequest = 8
    STSClientHello = 9
    STSServerResponse = 10
    STSClientVerify = 11
    EncryptedMessage = 12
    GetCertificate = 13
    PeerCertificate = 14


def _encode_bytes(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _decode_bytes(data: bytes, offset: int) -> tuple[bytes, int]:
    length = int.from_bytes(data[offset : offset + 4], "big")
    offset += 4
    return data[offset : offset + length], offset + length


# --- Pacotes STS ---
class STSClientHelloPacket:
    def __init__(self, client_dh_pub_bytes: bytes):
        self.client_dh_pub_bytes = client_dh_pub_bytes

    def serialize(self) -> bytes:
        return self.client_dh_pub_bytes

    @staticmethod
    def deserialize(data: bytes):
        return STSClientHelloPacket(data)


class STSServerResponsePacket:
    def __init__(self, server_dh_pub_bytes: bytes, cert_bytes: bytes, signature: bytes):
        self.server_dh_pub_bytes = server_dh_pub_bytes
        self.cert_bytes = cert_bytes
        self.signature = signature

    def serialize(self) -> bytes:
        payload = b""
        payload += _encode_bytes(self.server_dh_pub_bytes)
        payload += _encode_bytes(self.cert_bytes)
        payload += _encode_bytes(self.signature)
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        server_dh, offset = _decode_bytes(data, offset)
        cert_bytes, offset = _decode_bytes(data, offset)
        signature, offset = _decode_bytes(data, offset)
        return STSServerResponsePacket(server_dh, cert_bytes, signature)


class STSClientVerifyPacket:
    def __init__(self, cert_bytes: bytes, signature: bytes):
        self.cert_bytes = cert_bytes
        self.signature = signature

    def serialize(self) -> bytes:
        payload = b""
        payload += _encode_bytes(self.cert_bytes)
        payload += _encode_bytes(self.signature)
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        cert_bytes, offset = _decode_bytes(data, offset)
        signature, offset = _decode_bytes(data, offset)
        return STSClientVerifyPacket(cert_bytes, signature)


# --- Pacotes Standard de Chat ---
class RegisterPacket:
    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.username).to_bytes(1, byteorder="big")
        payload += self.username.encode("utf-8")
        payload += len(self.password).to_bytes(1, byteorder="big")
        payload += self.password.encode("utf-8")
        return payload

    @staticmethod
    def deserialize(data: bytes):
        username_length = int.from_bytes(data[0:1], byteorder="big")
        username = data[1 : 1 + username_length].decode("utf-8")
        password_length = int.from_bytes(
            data[1 + username_length : 2 + username_length], byteorder="big"
        )
        password = data[
            2 + username_length : 2 + username_length + password_length
        ].decode("utf-8")
        return RegisterPacket(username, password)


class LoginPacket:
    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.username).to_bytes(1, byteorder="big")
        payload += self.username.encode("utf-8")
        payload += len(self.password).to_bytes(1, byteorder="big")
        payload += self.password.encode("utf-8")
        return payload

    @staticmethod
    def deserialize(data: bytes):
        username_length = int.from_bytes(data[0:1], byteorder="big")
        username = data[1 : 1 + username_length].decode("utf-8")
        password_length = int.from_bytes(
            data[1 + username_length : 2 + username_length], byteorder="big"
        )
        password = data[
            2 + username_length : 2 + username_length + password_length
        ].decode("utf-8")
        return LoginPacket(username, password)


class SendMessagePacket:
    def __init__(self, recipient: str, message: str):
        self.recipient = recipient
        self.message = message

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.recipient).to_bytes(1, byteorder="big")
        payload += self.recipient.encode("utf-8")
        payload += len(self.message).to_bytes(2, byteorder="big")
        payload += self.message.encode("utf-8")
        return payload

    @staticmethod
    def deserialize(data: bytes):
        recipient_length = int.from_bytes(data[0:1], byteorder="big")
        recipient = data[1 : 1 + recipient_length].decode("utf-8")
        message_length = int.from_bytes(
            data[1 + recipient_length : 3 + recipient_length], byteorder="big"
        )
        message = data[
            3 + recipient_length : 3 + recipient_length + message_length
        ].decode("utf-8")
        return SendMessagePacket(recipient, message)


class EncryptedMessagePacket:
    def __init__(
        self,
        recipient: str,
        transport_info: bytes,
        signature: bytes,
        sender_cert_bytes: bytes,
        ciphertext: bytes,
    ):
        self.recipient = recipient
        self.transport_info = transport_info
        self.signature = signature
        self.sender_cert_bytes = sender_cert_bytes
        self.ciphertext = ciphertext

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.recipient).to_bytes(1, byteorder="big")
        payload += self.recipient.encode("utf-8")
        payload += _encode_bytes(self.transport_info)
        payload += _encode_bytes(self.signature)
        payload += _encode_bytes(self.sender_cert_bytes)
        payload += _encode_bytes(self.ciphertext)
        return payload

    @staticmethod
    def deserialize(data: bytes):
        print(f"Deserializing EncryptedMessagePacket with data length {len(data)}")
        offset = 0
        recipient_length = int.from_bytes(data[offset : offset + 1], byteorder="big")
        offset += 1
        recipient = data[offset : offset + recipient_length].decode("utf-8")
        offset += recipient_length
        transport_info, offset = _decode_bytes(data, offset)
        signature, offset = _decode_bytes(data, offset)
        sender_cert_bytes, offset = _decode_bytes(data, offset)
        ciphertext, offset = _decode_bytes(data, offset)
        print(f"DEBUG: Deserialized EncryptedMessagePacket: recipient={recipient}, transport_info_len={len(transport_info)}, signature_len={len(signature)}, sender_cert_len={len(sender_cert_bytes)}, ciphertext_len={len(ciphertext)}, ciphertext_preview={ciphertext[:20]}...")
        return EncryptedMessagePacket(
            recipient, transport_info, signature, sender_cert_bytes, ciphertext
        )


class MessagePacket:
    def __init__(self, sender: str, message: str):
        self.sender = sender
        self.message = message

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.sender).to_bytes(1, byteorder="big")
        payload += self.sender.encode("utf-8")
        payload += len(self.message).to_bytes(2, byteorder="big")
        payload += self.message.encode("utf-8")
        return payload

    @staticmethod
    def deserialize(data: bytes):
        sender_length = int.from_bytes(data[0:1], byteorder="big")
        sender = data[1 : 1 + sender_length].decode("utf-8")
        message_length = int.from_bytes(
            data[1 + sender_length : 3 + sender_length], byteorder="big"
        )
        message = data[3 + sender_length : 3 + sender_length + message_length].decode(
            "utf-8"
        )
        return MessagePacket(sender, message)


# --- Pacotes de Chaves Legados ---
class ServerCertificatePacket:
    def __init__(self, certificate_bytes: bytes):
        self.certificate_bytes = certificate_bytes

    def serialize(self) -> bytes:
        return self.certificate_bytes

    @staticmethod
    def deserialize(data: bytes):
        return ServerCertificatePacket(data)


class SessionKeyExchangePacket:
    def __init__(self, encrypted_session_key: bytes):
        self.encrypted_session_key = encrypted_session_key

    def serialize(self) -> bytes:
        return self.encrypted_session_key

    @staticmethod
    def deserialize(data: bytes):
        return SessionKeyExchangePacket(data)


class CertificateRequestPacket:
    def __init__(self, csr_bytes: bytes):
        self.csr_bytes = csr_bytes

    def serialize(self) -> bytes:
        return self.csr_bytes

    @staticmethod
    def deserialize(data: bytes):
        return CertificateRequestPacket(data)


class CertificateResponsePacket:
    def __init__(self, certificate_bytes: bytes):
        self.certificate_bytes = certificate_bytes

    def serialize(self) -> bytes:
        return self.certificate_bytes

    @staticmethod
    def deserialize(data: bytes):
        return CertificateResponsePacket(data)


class GetCertificatePacket:
    def __init__(self, username: str):
        self.username = username

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.username).to_bytes(1, byteorder="big")
        payload += self.username.encode("utf-8")
        return payload

    @staticmethod
    def deserialize(data: bytes):
        username_length = int.from_bytes(data[0:1], byteorder="big")
        username = data[1 : 1 + username_length].decode("utf-8")
        return GetCertificatePacket(username)


class PeerCertificatePacket:
    def __init__(self, username: str, certificate_bytes: bytes):
        self.username = username
        self.certificate_bytes = certificate_bytes

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.username).to_bytes(1, byteorder="big")
        payload += self.username.encode("utf-8")
        payload += _encode_bytes(self.certificate_bytes)
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        username_length = int.from_bytes(data[offset : offset + 1], byteorder="big")
        offset += 1
        username = data[offset : offset + username_length].decode("utf-8")
        offset += username_length
        cert_bytes, offset = _decode_bytes(data, offset)
        return PeerCertificatePacket(username, cert_bytes)


# --- CORE SER/DE ROUTERS ---
def serialize_packet(packet) -> bytes:
    if isinstance(packet, RegisterPacket):
        pt = PacketType.Register
    elif isinstance(packet, LoginPacket):
        pt = PacketType.Login
    elif isinstance(packet, SendMessagePacket):
        pt = PacketType.SendMessage
    elif isinstance(packet, MessagePacket):
        pt = PacketType.MessagePacket
    elif isinstance(packet, ServerCertificatePacket):
        pt = PacketType.ServerCertificate
    elif isinstance(packet, SessionKeyExchangePacket):
        pt = PacketType.SessionKeyExchange
    elif isinstance(packet, CertificateRequestPacket):
        pt = PacketType.CertificateRequest
    elif isinstance(packet, CertificateResponsePacket):
        pt = PacketType.CertificateResponse
    elif isinstance(packet, EncryptedMessagePacket):
        pt = PacketType.EncryptedMessage
    elif isinstance(packet, GetCertificatePacket):
        pt = PacketType.GetCertificate
    elif isinstance(packet, PeerCertificatePacket):
        pt = PacketType.PeerCertificate
    elif isinstance(packet, STSClientHelloPacket):
        pt = PacketType.STSClientHello
    elif isinstance(packet, STSServerResponsePacket):
        pt = PacketType.STSServerResponse
    elif isinstance(packet, STSClientVerifyPacket):
        pt = PacketType.STSClientVerify
    else:
        raise ValueError(f"Unknown packet {type(packet)}")

    return pt.value.to_bytes(1, "big") + packet.serialize()


def deserialize_packet(data: bytes):
    packet_type = data[0]
    payload = data[1:]

    if packet_type == PacketType.Register.value:
        return RegisterPacket.deserialize(payload)
    elif packet_type == PacketType.Login.value:
        return LoginPacket.deserialize(payload)
    elif packet_type == PacketType.SendMessage.value:
        return SendMessagePacket.deserialize(payload)
    elif packet_type == PacketType.MessagePacket.value:
        return MessagePacket.deserialize(payload)
    elif packet_type == PacketType.ServerCertificate.value:
        return ServerCertificatePacket.deserialize(payload)
    elif packet_type == PacketType.SessionKeyExchange.value:
        return SessionKeyExchangePacket.deserialize(payload)
    elif packet_type == PacketType.CertificateRequest.value:
        return CertificateRequestPacket.deserialize(payload)
    elif packet_type == PacketType.CertificateResponse.value:
        return CertificateResponsePacket.deserialize(payload)
    elif packet_type == PacketType.STSClientHello.value:
        return STSClientHelloPacket.deserialize(payload)
    elif packet_type == PacketType.STSServerResponse.value:
        return STSServerResponsePacket.deserialize(payload)
    elif packet_type == PacketType.STSClientVerify.value:
        return STSClientVerifyPacket.deserialize(payload)
    elif packet_type == PacketType.EncryptedMessage.value:
        return EncryptedMessagePacket.deserialize(payload)
    elif packet_type == PacketType.GetCertificate.value:
        return GetCertificatePacket.deserialize(payload)
    elif packet_type == PacketType.PeerCertificate.value:
        return PeerCertificatePacket.deserialize(payload)
    else:
        raise ValueError(f"Unknown packet type {packet_type}")


# --- Networking Helpers ---
def send_framed_data(sock: socket.socket, data: bytes):
    sock.sendall(len(data).to_bytes(4, byteorder="big") + data)


def recv_framed_data(sock: socket.socket) -> bytes | None:
    try:
        raw_len = sock.recv(4)
        if not raw_len:
            return None
        msg_len = int.from_bytes(raw_len, byteorder="big")

        data = b""
        while len(data) < msg_len:
            packet = sock.recv(min(4096, msg_len - len(data)))
            if not packet:
                return None
            data += packet
        return data
    except Exception:
        return None
