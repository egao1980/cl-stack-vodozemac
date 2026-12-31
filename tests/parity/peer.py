"""The Python side of the parity check of cl-stack-vodozemac.

Needs the PyPI package vodozemac 0.10.0 (MIT, github.com/matrix-nio/vodozemac-python),
which is built on the Rust crate vodozemac 0.10.0.

    uv run --no-project --with vodozemac==0.10.0 python peer.py make > python.tsv
    uv run --no-project --with vodozemac==0.10.0 python peer.py serve

make   writes the fixture that the Rove tests read: NAME, a tab, VALUE per line.
serve  answers one command per line for the system cl-stack-vodozemac/parity.

All keys made here are for tests only. They protect nothing.
"""

import base64
import importlib.metadata
import sys

import vodozemac as v

PICKLE_KEY = bytes(range(32))  # test only


def b64(data):
    return base64.b64encode(bytes(data)).decode().rstrip("=")


def unb64(text):
    return base64.b64decode(text + "=" * (-len(text) % 4))


def curve(text):
    return v.Curve25519PublicKey.from_base64(text)


def olm_parts(message):
    kind, body = message.to_parts()
    return [str(kind), b64(body)]


def make():
    def put(name, *values):
        print(name + "\t" + "\t".join(values))

    print("# Made by peer.py with vodozemac 0.10.0. Test keys only: they protect nothing.")
    alice, bob = v.Account(), v.Account()
    bob.generate_one_time_keys(3)
    keys = {i: k.to_base64() for i, k in bob.one_time_keys.items()}
    put("bob-account", bob.pickle(PICKLE_KEY))
    put("bob-ed25519", bob.ed25519_key.to_base64())
    put("bob-curve25519", bob.curve25519_key.to_base64())
    put("bob-signature", bob.sign("signed by Python ✓".encode()).to_base64())
    for i, k in sorted(keys.items()):
        put("bob-one-time-key", i, k)
    put("alice-curve25519", alice.curve25519_key.to_base64())

    session = alice.create_outbound_session(bob.curve25519_key, curve(sorted(keys.items())[0][1]))
    put("olm-session-id", session.session_id)
    put("olm-pre-key", *olm_parts(session.encrypt("a pre-key message ✓".encode())))
    put("olm-outbound-session", session.pickle(PICKLE_KEY))
    # The same state gives the same message: Lisp must make this one byte for byte.
    message = session.encrypt(b"from the same state")
    put("olm-same-state", *olm_parts(message))

    inbound, _ = bob.create_inbound_session(alice.curve25519_key, message.to_pre_key())
    session.decrypt(inbound.encrypt(b"an answer"))
    put("olm-inbound-session", inbound.pickle(PICKLE_KEY))
    put("olm-normal", *olm_parts(session.encrypt(b"a normal message")))

    group = v.GroupSession()
    put("megolm-session-id", group.session_id)
    put("megolm-session-key", group.session_key.to_base64())
    receiver = v.InboundGroupSession(group.session_key)
    for text in ["first", "second ✓", ""]:
        put("megolm-message", group.encrypt(text.encode()).to_base64())
    put("megolm-export-2", receiver.export_at(2).to_base64())
    put("megolm-inbound-session", receiver.pickle(PICKLE_KEY))
    put("megolm-group-session", group.pickle(PICKLE_KEY))
    put("megolm-same-state", group.encrypt(b"from the same state").to_base64())


class Peer:
    def __init__(self):
        self.objects = {}

    def version(self):
        return (importlib.metadata.version("vodozemac"),)

    def account(self, name):
        account = self.objects[name] = v.Account()
        account.generate_one_time_keys(1)
        key = next(iter(account.one_time_keys.values())).to_base64()
        account.mark_keys_as_published()
        return account.curve25519_key.to_base64(), account.ed25519_key.to_base64(), key

    def sign(self, name, message):
        return (self.objects[name].sign(unb64(message)).to_base64(),)

    def verify(self, key, message, signature):
        v.Ed25519PublicKey.from_base64(key).verify_signature(
            unb64(message), v.Ed25519Signature.from_base64(signature))
        return ("true",)

    def outbound(self, account, name, identity, one_time):
        self.objects[name] = self.objects[account].create_outbound_session(curve(identity), curve(one_time))
        return (self.objects[name].session_id,)

    def inbound(self, account, name, identity, body):
        self.objects[name], plaintext = self.objects[account].create_inbound_session(
            curve(identity), v.PreKeyMessage.from_base64(body))
        return b64(plaintext), self.objects[name].session_id

    def encrypt(self, name, plaintext):
        return olm_parts(self.objects[name].encrypt(unb64(plaintext)))

    def decrypt(self, name, kind, body):
        return (b64(self.objects[name].decrypt(v.AnyOlmMessage.from_parts(int(kind), unb64(body)))),)

    def group(self, name):
        group = self.objects[name] = v.GroupSession()
        return group.session_id, group.session_key.to_base64()

    def group_encrypt(self, name, plaintext):
        return (self.objects[name].encrypt(unb64(plaintext)).to_base64(),)

    def receive(self, name, key):
        self.objects[name] = v.InboundGroupSession(v.SessionKey(key))
        return (self.objects[name].session_id,)

    def receive_exported(self, name, key):
        self.objects[name] = v.InboundGroupSession.import_session(v.ExportedSessionKey(key))
        return self.objects[name].session_id, str(self.objects[name].first_known_index)

    def export(self, name, index):
        return (self.objects[name].export_at(int(index)).to_base64(),)

    def group_decrypt(self, name, body):
        message = self.objects[name].decrypt(v.MegolmMessage.from_base64(body))
        return b64(message.plaintext), str(message.message_index)

    def unpickle(self, kind, name, text):
        kinds = {"account": v.Account, "olm-session": v.Session,
                 "group-session": v.GroupSession, "inbound-group-session": v.InboundGroupSession}
        self.objects[name] = kinds[kind].from_pickle(text, PICKLE_KEY)
        return ("true",)

    def pickle(self, name):
        return (self.objects[name].pickle(PICKLE_KEY),)

    def keys(self, name):
        account = self.objects[name]
        return account.curve25519_key.to_base64(), account.ed25519_key.to_base64()

    def sas(self, name):
        self.objects[name] = v.Sas()
        return (self.objects[name].public_key.to_base64(),)

    def establish(self, name, key):
        self.objects[name] = self.objects[name].diffie_hellman(curve(key))
        return ("true",)

    def short(self, name, info):
        shown = self.objects[name].bytes(info)
        return " ".join(map(str, shown.emoji_indices)), " ".join(map(str, shown.decimals))

    def mac(self, name, message, info):
        sas = self.objects[name]
        return sas.calculate_mac(message, info), sas.calculate_mac_invalid_base64(message, info)

    def verify_mac(self, name, message, info, mac):
        self.objects[name].verify_mac(message, info, mac)
        return ("true",)


def serve():
    peer = Peer()
    for line in sys.stdin:
        command, *arguments = line.rstrip("\r\n").split("\t")
        try:
            answer = "ok\t" + "\t".join(getattr(peer, command)(*arguments))
        except ValueError as error:  # every vodozemac exception is one
            answer = "refused\t" + type(error).__name__ + "\t" + " ".join(str(error).split())
        print(answer, flush=True)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    {"make": make, "serve": serve}[sys.argv[1]]()
