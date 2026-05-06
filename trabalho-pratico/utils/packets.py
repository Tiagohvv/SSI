from enum import Enum
import socket

MAX_OPKS = 10

class PacketType(Enum):
    Register = 0
    Login = 1
    CSRRequest = 6
    CertificateResponse = 7
    CertificateRequest = 8
    STSClientHello = 9
    STSServerResponse = 10
    STSClientVerify = 11
    EncryptedMessage = 12
    GetCertificate = 13
    PeerCertificate = 14
    UploadPrekeys = 15
    FetchPrekeyBundle = 16
    PrekeyBundle = 17
    PrekeyRequest = 18
    CreateGroup = 19
    GroupMessage = 20
    GroupInfo = 21
    ContactsUpdate = 22
    ContactsList = 23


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



class EncryptedMessagePacket:
    def __init__(
        self,
        recipient: str,
        ek_a_bytes: bytes,
        signature: bytes,
        sender_cert_bytes: bytes,
        ciphertext: bytes,
        used_opk_bytes: bytes | None = None,
        group_id: int | None = None,
        sender_name: str | None = None,
        group_key_encrypted: bytes | None = None
    ):
        self.recipient = recipient
        self.ek_a_bytes = ek_a_bytes
        self.signature = signature
        self.sender_cert_bytes = sender_cert_bytes
        self.ciphertext = ciphertext
        self.used_opk_bytes = used_opk_bytes
        self.group_id = group_id
        self.sender_name = sender_name
        self.group_key_encrypted = group_key_encrypted

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.recipient).to_bytes(1, byteorder="big")
        payload += self.recipient.encode("utf-8")
        payload += _encode_bytes(self.ek_a_bytes)
        payload += _encode_bytes(self.signature)
        payload += _encode_bytes(self.sender_cert_bytes)
        payload += _encode_bytes(self.ciphertext)
        
        if self.used_opk_bytes:
            payload += b"\x01"
            payload += _encode_bytes(self.used_opk_bytes)
        else:
            payload += b"\x00"
            
        # Group fields
        if self.group_id is not None:
            payload += b"\x01"
            payload += self.group_id.to_bytes(4, "big")
        else:
            payload += b"\x00"
            
        if self.sender_name:
            payload += b"\x01"
            payload += _encode_bytes(self.sender_name.encode("utf-8"))
        else:
            payload += b"\x00"
            
        if self.group_key_encrypted:
            payload += b"\x01"
            payload += _encode_bytes(self.group_key_encrypted)
        else:
            payload += b"\x00"
            
        return payload

    @staticmethod
    def deserialize(data: bytes, debug: bool = False):
        if debug:
            print(f"Deserializing EncryptedMessagePacket with data length {len(data)}")
        offset = 0
        recipient_length = int.from_bytes(data[offset : offset + 1], byteorder="big")
        offset += 1
        recipient = data[offset : offset + recipient_length].decode("utf-8")
        offset += recipient_length
        ek_a_bytes, offset = _decode_bytes(data, offset)
        signature, offset = _decode_bytes(data, offset)
        sender_cert_bytes, offset = _decode_bytes(data, offset)
        ciphertext, offset = _decode_bytes(data, offset)
        
        has_opk = data[offset] == 1
        offset += 1
        used_opk_bytes = None
        if has_opk:
            used_opk_bytes, offset = _decode_bytes(data, offset)

        group_id = None
        if offset < len(data):
            has_group = data[offset] == 1
            offset += 1
            if has_group:
                group_id = int.from_bytes(data[offset : offset + 4], "big")
                offset += 4
                
        sender_name = None
        if offset < len(data):
            has_sender = data[offset] == 1
            offset += 1
            if has_sender:
                sn_bytes, offset = _decode_bytes(data, offset)
                sender_name = sn_bytes.decode("utf-8")
                
        group_key_encrypted = None
        if offset < len(data):
            has_gk = data[offset] == 1
            offset += 1
            if has_gk:
                group_key_encrypted, offset = _decode_bytes(data, offset)

        if debug:
            print(f"DEBUG: Deserialized EncryptedMessagePacket: recipient={recipient}, group_id={group_id}, sender={sender_name}")
        
        return EncryptedMessagePacket(
            recipient, ek_a_bytes, signature, sender_cert_bytes, ciphertext, used_opk_bytes, group_id, sender_name, group_key_encrypted
        )


# --- Pacotes de Chaves ---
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


class UploadPrekeysPacket:
    def __init__(self, spk_bytes: bytes, spk_signature: bytes, opks_bytes: list[bytes]):
        self.spk_bytes = spk_bytes
        self.spk_signature = spk_signature
        self.opks_bytes = opks_bytes

    def serialize(self) -> bytes:
        payload = b""
        payload += _encode_bytes(self.spk_bytes)
        payload += _encode_bytes(self.spk_signature)
        payload += len(self.opks_bytes).to_bytes(4, "big")
        for opk in self.opks_bytes:
            payload += _encode_bytes(opk)
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        spk_bytes, offset = _decode_bytes(data, offset)
        spk_signature, offset = _decode_bytes(data, offset)
        num_opks = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        opks = []
        for _ in range(num_opks):
            opk, offset = _decode_bytes(data, offset)
            opks.append(opk)
        return UploadPrekeysPacket(spk_bytes, spk_signature, opks)


class FetchPrekeyBundlePacket:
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
        return FetchPrekeyBundlePacket(username)


class PrekeyBundlePacket:
    def __init__(self, username: str, ik_bytes: bytes, spk_bytes: bytes, spk_signature: bytes, opk_bytes: bytes | None = None):
        self.username = username
        self.ik_bytes = ik_bytes
        self.spk_bytes = spk_bytes
        self.spk_signature = spk_signature
        self.opk_bytes = opk_bytes

    def serialize(self) -> bytes:
        payload = b""
        payload += len(self.username).to_bytes(1, byteorder="big")
        payload += self.username.encode("utf-8")
        payload += _encode_bytes(self.ik_bytes)
        payload += _encode_bytes(self.spk_bytes)
        payload += _encode_bytes(self.spk_signature)
        if self.opk_bytes:
            payload += b"\x01"
            payload += _encode_bytes(self.opk_bytes)
        else:
            payload += b"\x00"
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        username_length = int.from_bytes(data[offset : offset + 1], byteorder="big")
        offset += 1
        username = data[offset : offset + username_length].decode("utf-8")
        offset += username_length
        ik_bytes, offset = _decode_bytes(data, offset)
        spk_bytes, offset = _decode_bytes(data, offset)
        spk_signature, offset = _decode_bytes(data, offset)
        has_opk = data[offset] == 1
        offset += 1
        opk_bytes = None
        if has_opk:
            opk_bytes, offset = _decode_bytes(data, offset)
        return PrekeyBundlePacket(username, ik_bytes, spk_bytes, spk_signature, opk_bytes)


class PrekeyRequestPacket:
    def __init__(self, count: int):
        self.count = count

    def serialize(self) -> bytes:
        return self.count.to_bytes(4, "big")

    @staticmethod
    def deserialize(data: bytes):
        count = int.from_bytes(data, "big")
        return PrekeyRequestPacket(count)


# --- Pacotes de Grupo ---
class GroupMessageHeader:
    """
    Representa o cabeçalho de uma mensagem de grupo para um membro específico.
    Encapsula o material X3DH (EK_A, assinatura, certificado, OPK opcional)
    e a chave da mensagem cifrada para esse membro.
    """
    def __init__(
        self,
        ek_a: bytes,
        signature: bytes,
        sender_cert: bytes,
        encrypted_msg_key: bytes,
        opk: bytes | None = None
    ):
        self.ek_a = ek_a
        self.signature = signature
        self.sender_cert = sender_cert
        self.encrypted_msg_key = encrypted_msg_key
        self.opk = opk

    def to_bytes(self) -> bytes:
        """Serializa o cabeçalho para bytes."""
        data = _encode_bytes(self.ek_a)
        data += _encode_bytes(self.signature)
        data += _encode_bytes(self.sender_cert)
        if self.opk:
            data += b"\x01"
            data += _encode_bytes(self.opk)
        else:
            data += b"\x00"
        data += _encode_bytes(self.encrypted_msg_key)
        return data

    @staticmethod
    def from_bytes(data: bytes) -> "GroupMessageHeader":
        """Desserializa um cabeçalho de bytes."""
        offset = 0
        ek_a, offset = _decode_bytes(data, offset)
        signature, offset = _decode_bytes(data, offset)
        sender_cert, offset = _decode_bytes(data, offset)
        has_opk = data[offset] == 1
        offset += 1
        opk = None
        if has_opk:
            opk, offset = _decode_bytes(data, offset)
        encrypted_msg_key, offset = _decode_bytes(data, offset)
        return GroupMessageHeader(ek_a, signature, sender_cert, encrypted_msg_key, opk)


class CreateGroupPacket:
    def __init__(self, group_name: str, members: list[str]):
        self.group_name = group_name
        self.members = members

    def serialize(self) -> bytes:
        payload = _encode_bytes(self.group_name.encode("utf-8"))
        payload += len(self.members).to_bytes(4, "big")
        for m in self.members:
            payload += _encode_bytes(m.encode("utf-8"))
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        gn_bytes, offset = _decode_bytes(data, offset)
        num_m = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        members = []
        for _ in range(num_m):
            m_bytes, offset = _decode_bytes(data, offset)
            members.append(m_bytes.decode("utf-8"))
        return CreateGroupPacket(gn_bytes.decode("utf-8"), members)


class GroupMessagePacket:
    def __init__(self, group_id: int, headers: dict[str, bytes], ciphertext: bytes):
        self.group_id = group_id
        self.headers = headers  # username -> serialized header
        self.ciphertext = ciphertext

    def serialize(self) -> bytes:
        payload = self.group_id.to_bytes(4, "big")
        payload += len(self.headers).to_bytes(4, "big")
        for user, h_data in self.headers.items():
            payload += _encode_bytes(user.encode("utf-8"))
            payload += _encode_bytes(h_data)
        payload += _encode_bytes(self.ciphertext)
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        group_id = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        num_h = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        headers = {}
        for _ in range(num_h):
            user_bytes, offset = _decode_bytes(data, offset)
            h_data, offset = _decode_bytes(data, offset)
            headers[user_bytes.decode("utf-8")] = h_data
        ciphertext, offset = _decode_bytes(data, offset)
        return GroupMessagePacket(group_id, headers, ciphertext)


class GroupInfoPacket:
    def __init__(self, group_id: int, group_name: str, members: list[str]):
        self.group_id = group_id
        self.group_name = group_name
        self.members = members

    def serialize(self) -> bytes:
        payload = self.group_id.to_bytes(4, "big")
        payload += _encode_bytes(self.group_name.encode("utf-8"))
        payload += len(self.members).to_bytes(4, "big")
        for m in self.members:
            payload += _encode_bytes(m.encode("utf-8"))
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        group_id = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        gn_bytes, offset = _decode_bytes(data, offset)
        num_m = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        members = []
        for _ in range(num_m):
            m_bytes, offset = _decode_bytes(data, offset)
            members.append(m_bytes.decode("utf-8"))
        return GroupInfoPacket(group_id, gn_bytes.decode("utf-8"), members)


class ContactsUpdatePacket:
    def __init__(self, contact_username: str):
        self.contact_username = contact_username

    def serialize(self) -> bytes:
        return _encode_bytes(self.contact_username.encode("utf-8"))

    @staticmethod
    def deserialize(data: bytes):
        name_bytes, _ = _decode_bytes(data, 0)
        return ContactsUpdatePacket(name_bytes.decode("utf-8"))


class ContactsListPacket:
    def __init__(self, contacts: list[str]):
        self.contacts = contacts

    def serialize(self) -> bytes:
        payload = len(self.contacts).to_bytes(4, "big")
        for name in self.contacts:
            payload += _encode_bytes(name.encode("utf-8"))
        return payload

    @staticmethod
    def deserialize(data: bytes):
        offset = 0
        count = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        contacts = []
        for _ in range(count):
            name_bytes, offset = _decode_bytes(data, offset)
            contacts.append(name_bytes.decode("utf-8"))
        return ContactsListPacket(contacts)


_PACKET_TYPE_MAP: dict[type, PacketType] = {
    LoginPacket:               PacketType.Login,
    STSClientHelloPacket:      PacketType.STSClientHello,
    STSServerResponsePacket:   PacketType.STSServerResponse,
    STSClientVerifyPacket:     PacketType.STSClientVerify,
    CertificateRequestPacket:  PacketType.CertificateRequest,
    CertificateResponsePacket: PacketType.CertificateResponse,
    EncryptedMessagePacket:    PacketType.EncryptedMessage,
    GetCertificatePacket:      PacketType.GetCertificate,
    PeerCertificatePacket:     PacketType.PeerCertificate,
    UploadPrekeysPacket:       PacketType.UploadPrekeys,
    FetchPrekeyBundlePacket:   PacketType.FetchPrekeyBundle,
    PrekeyBundlePacket:        PacketType.PrekeyBundle,
    PrekeyRequestPacket:       PacketType.PrekeyRequest,
    CreateGroupPacket:         PacketType.CreateGroup,
    GroupMessagePacket:        PacketType.GroupMessage,
    GroupInfoPacket:           PacketType.GroupInfo,
    ContactsUpdatePacket:       PacketType.ContactsUpdate,
    ContactsListPacket:         PacketType.ContactsList,
}


def serialize_packet(packet) -> bytes:
    pt = _PACKET_TYPE_MAP.get(type(packet))
    if pt is None:
        raise ValueError(f"Unknown packet type: {type(packet)}")
    return pt.value.to_bytes(1, "big") + packet.serialize()


_DESERIALIZE_MAP: dict[int, type] = {
    PacketType.Login.value:             LoginPacket,
    PacketType.STSClientHello.value:    STSClientHelloPacket,
    PacketType.STSServerResponse.value: STSServerResponsePacket,
    PacketType.STSClientVerify.value:   STSClientVerifyPacket,
    PacketType.CertificateRequest.value:  CertificateRequestPacket,
    PacketType.CertificateResponse.value: CertificateResponsePacket,
    PacketType.EncryptedMessage.value:  EncryptedMessagePacket,
    PacketType.GetCertificate.value:    GetCertificatePacket,
    PacketType.PeerCertificate.value:   PeerCertificatePacket,
    PacketType.UploadPrekeys.value:     UploadPrekeysPacket,
    PacketType.FetchPrekeyBundle.value: FetchPrekeyBundlePacket,
    PacketType.PrekeyBundle.value:      PrekeyBundlePacket,
    PacketType.PrekeyRequest.value:     PrekeyRequestPacket,
    PacketType.CreateGroup.value:       CreateGroupPacket,
    PacketType.GroupMessage.value:      GroupMessagePacket,
    PacketType.GroupInfo.value:         GroupInfoPacket,
    PacketType.ContactsUpdate.value:    ContactsUpdatePacket,
    PacketType.ContactsList.value:      ContactsListPacket,
}


def deserialize_packet(data: bytes, debug: bool = False):
    cls = _DESERIALIZE_MAP.get(data[0])
    if cls is None:
        raise ValueError(f"Unknown packet type: {data[0]}")
    if cls is EncryptedMessagePacket:
        return cls.deserialize(data[1:], debug=debug)
    return cls.deserialize(data[1:])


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
