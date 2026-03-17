from enum import Enum


class PacketType(Enum):
  Register = 0
  Login = 1
  SendMessage = 2
  MessagePacket = 3


class RegisterPacket:
  def __init__(self, username: str, password: str):
    self.username = username
    self.password = password

  def serialize(self) -> bytes:
    payload = b""
    payload += len(self.username).to_bytes(1, byteorder='big')
    payload += self.username.encode('utf-8')
    payload += len(self.password).to_bytes(1, byteorder='big')
    payload += self.password.encode('utf-8')
    return payload

  @staticmethod
  def deserialize(data: bytes):
    username_length = int.from_bytes(data[0:1], byteorder='big')
    username = data[1:1+username_length].decode('utf-8')
    password_length = int.from_bytes(data[1+username_length:2+username_length], byteorder='big')
    password = data[2+username_length:2+username_length+password_length].decode('utf-8')
    return RegisterPacket(username, password)

class LoginPacket:
  def __init__(self, username: str, password: str):
    self.username = username
    self.password = password

  def serialize(self) -> bytes:
    payload = b""
    payload += len(self.username).to_bytes(1, byteorder='big')
    payload += self.username.encode('utf-8')
    payload += len(self.password).to_bytes(1, byteorder='big')
    payload += self.password.encode('utf-8')
    return payload

  @staticmethod
  def deserialize(data: bytes):
    username_length = int.from_bytes(data[0:1], byteorder='big')
    username = data[1:1+username_length].decode('utf-8')
    password_length = int.from_bytes(data[1+username_length:2+username_length], byteorder='big')
    password = data[2+username_length:2+username_length+password_length].decode('utf-8')
    return LoginPacket(username, password)

class SendMessagePacket:
  def __init__(self, recipient: str, message: str):
    self.recipient = recipient
    self.message = message

  def serialize(self) -> bytes:
    payload = b""
    payload += len(self.recipient).to_bytes(1, byteorder='big')
    payload += self.recipient.encode('utf-8')
    payload += len(self.message).to_bytes(2, byteorder='big')
    payload += self.message.encode('utf-8')
    return payload

  @staticmethod
  def deserialize(data: bytes):
    recipient_length = int.from_bytes(data[0:1], byteorder='big')
    recipient = data[1:1+recipient_length].decode('utf-8')
    message_length = int.from_bytes(data[1+recipient_length:3+recipient_length], byteorder='big')
    message = data[3+recipient_length:3+recipient_length+message_length].decode('utf-8')
    return SendMessagePacket(recipient, message)

class MessagePacket:
  def __init__(self, sender: str, message: str):
    self.sender = sender
    self.message = message

  def serialize(self) -> bytes:
    payload = b""
    payload += len(self.sender).to_bytes(1, byteorder='big')
    payload += self.sender.encode('utf-8')
    payload += len(self.message).to_bytes(2, byteorder='big')
    payload += self.message.encode('utf-8')
    return payload

  @staticmethod
  def deserialize(data: bytes):
    sender_length = int.from_bytes(data[0:1], byteorder='big')
    sender = data[1:1+sender_length].decode('utf-8')
    message_length = int.from_bytes(data[1+sender_length:3+sender_length], byteorder='big')
    message = data[3+sender_length:3+sender_length+message_length].decode('utf-8')
    return MessagePacket(sender, message)

def deserialize_packet(data: bytes):
  packet_type = PacketType(int.from_bytes(data[0:1], byteorder='big'))
  payload = data[1:]

  if packet_type == PacketType.Register:
    return RegisterPacket.deserialize(payload)
  elif packet_type == PacketType.Login:
    return LoginPacket.deserialize(payload)
  elif packet_type == PacketType.SendMessage:
    return SendMessagePacket.deserialize(payload)
  elif packet_type == PacketType.MessagePacket:
    return MessagePacket.deserialize(payload)
  else:
    raise ValueError("Unknown packet type")

def serialize_packet(packet) -> bytes:
  packet_type = get_packet_type(packet)
  payload = packet.serialize()
  return packet_type.to_bytes(1, byteorder='big') + payload

def get_packet_type(packet) -> int:
  if isinstance(packet, RegisterPacket):
    return PacketType.Register.value
  elif isinstance(packet, LoginPacket):
    return PacketType.Login.value
  elif isinstance(packet, SendMessagePacket):
    return PacketType.SendMessage.value
  elif isinstance(packet, MessagePacket):
    return PacketType.MessagePacket.value
  else:
    raise ValueError("Unknown packet type")
