#!/usr/bin/env python3
"""Full OMEMO 2 sessions against unmodified Twomemo 2.1, not shared primitives.

Disposable identities and explicit fixture-only trust. No production accounts.
Run with the pinned tools/interop-requirements.txt environment after building
tools/dotnet-interop. --live additionally uses two real Slixmpp XMPP connections.
"""
import argparse
import asyncio
import base64
import copy
import json
import secrets
from pathlib import Path
import xml.etree.ElementTree as ET

from omemo import Message
from omemo.session import Initiation
from omemo.storage import Storage, Just, Nothing
from twomemo import Twomemo
from twomemo.etree import serialize_bundle, parse_bundle, serialize_message, parse_message

OMEMO = "urn:xmpp:omemo:2"
SCE = "urn:xmpp:sce:1"
CLIENT = "jabber:client"
RTT = "urn:xmpp:rtt:0"


class Memory(Storage):
    def __init__(self):
        super().__init__(disable_cache=True)
        self.data = {}

    async def _load(self, key):
        return Just(copy.deepcopy(self.data[key])) if key in self.data else Nothing()

    async def _store(self, key, value):
        self.data[key] = copy.deepcopy(value)

    async def _delete(self, key):
        self.data.pop(key, None)


class Dotnet:
    async def start(self):
        dll = Path(__file__).parent / "dotnet-interop/bin/Release/net10.0/InteropDriver.dll"
        self.process = await asyncio.create_subprocess_exec("dotnet", str(dll),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        return self

    async def call(self, **command):
        self.process.stdin.write((json.dumps(command) + "\n").encode())
        await self.process.stdin.drain()
        line = await asyncio.wait_for(self.process.stdout.readline(), 15)
        if not line:
            raise RuntimeError("C# driver exited")
        return json.loads(line)

    async def ok(self, **command):
        response = await self.call(**command)
        assert response["ok"], response
        return response["result"]

    async def close(self):
        self.process.stdin.close()
        await asyncio.wait_for(self.process.wait(), 10)


class TwomemoClient:
    """Independent session engine, with a thin standard XML/SCE test adapter."""
    def __init__(self, jid, device_id=901):
        self.jid, self.bare, self.device_id = jid, jid.split("/")[0], device_id
        self.storage = Memory()
        self.backend = Twomemo(self.storage)
        self.trusted = {}

    async def setup(self):
        await self.backend.generate_pre_keys(100)
        self.bundle = await self.backend.get_bundle(self.bare, self.device_id)
        return ET.tostring(serialize_bundle(self.bundle), encoding="unicode")

    def trust(self, jid, device_id, bundle_xml):
        # Deliberate user confirmation in a fictional fixture, never TOFU for
        # arbitrary live messages. Signature verification remains in X3DH.
        self.trusted[(jid.split("/")[0], device_id)] = parse_bundle(ET.fromstring(bundle_xml), jid.split("/")[0], device_id)

    async def send(self, to, device_id, content):
        bare = to.split("/")[0]
        bundle = self.trusted[(bare, device_id)]
        envelope = ET.Element(f"{{{SCE}}}envelope")
        ET.SubElement(envelope, f"{{{SCE}}}content").append(ET.fromstring(content))
        ET.SubElement(envelope, f"{{{SCE}}}from", {"jid": self.bare})
        ET.SubElement(envelope, f"{{{SCE}}}to", {"jid": bare})
        ET.SubElement(envelope, f"{{{SCE}}}rpad").text = secrets.token_hex(160)
        payload, material = await self.backend.encrypt_plaintext(ET.tostring(envelope, encoding="utf-8"))
        session = await self.backend.load_session(bare, device_id)
        if session is None:
            session, encrypted = await self.backend.build_session_active(bare, device_id, bundle, material)
        else:
            encrypted = await self.backend.encrypt_key_material(session, material)
        exchange = session.key_exchange if session.initiation == Initiation.ACTIVE and not session.confirmed else None
        wire = serialize_message(Message(OMEMO, self.bare, self.device_id, payload, frozenset({(encrypted, exchange)})))
        stanza = ET.Element(f"{{{CLIENT}}}message", {"from": self.jid, "to": to, "type": "chat"})
        stanza.append(wire)
        await self.backend.store_session(session)
        return ET.tostring(stanza, encoding="unicode")

    async def receive(self, xml):
        stanza = ET.fromstring(xml)
        sender = stanza.attrib["from"].split("/")[0]
        message = parse_message(stanza.find(f"{{{OMEMO}}}encrypted"), sender)
        trusted = self.trusted[(sender, message.device_id)]
        pairs = [(key, exchange) for key, exchange in message.keys
            if key.bare_jid == self.bare and key.device_id == self.device_id]
        assert len(pairs) == 1
        key, exchange = pairs[0]
        session = await self.backend.load_session(sender, message.device_id)
        if exchange is not None:
            assert exchange.identity_key == trusted.identity_key
        if exchange is not None and (session is None or not exchange.builds_same_session(session.key_exchange)):
            session, material = await self.backend.build_session_passive(sender, message.device_id, exchange, key)
            await self.backend.hide_pre_key(session)
        else:
            assert session is not None
            material = await self.backend.decrypt_key_material(session, key)
        plaintext = await self.backend.decrypt_plaintext(message.content, material)
        envelope = ET.fromstring(plaintext)
        assert envelope.tag == f"{{{SCE}}}envelope"
        assert envelope.find(f"{{{SCE}}}from").get("jid") == sender
        assert envelope.find(f"{{{SCE}}}to").get("jid") == self.bare
        assert envelope.find(f"{{{SCE}}}rpad") is not None
        content = list(envelope.find(f"{{{SCE}}}content"))
        await self.backend.store_session(session)
        return content


def body(text):
    element = ET.Element(f"{{{CLIENT}}}body")
    element.text = text
    return ET.tostring(element, encoding="unicode")


def only_text(content):
    assert len(content) == 1
    return ET.fromstring(content[0]).text if isinstance(content[0], str) else content[0].text


async def offline():
    checks = 0
    driver = await Dotnet().start()
    try:
        for initiator in ("dotnet", "twomemo"):
            tt = "tt@example.test/fixture"
            py = TwomemoClient("python@example.test/fixture")
            own = await driver.ok(op="init", jid=tt)
            peer_bundle = await py.setup()
            await driver.ok(op="trust", jid=py.jid, deviceId=py.device_id, bundle=peer_bundle)
            py.trust(tt, own["deviceId"], own["bundle"])
            if initiator == "twomemo":
                xml = await py.send(tt, own["deviceId"], body("independent initiator 😀"))
                got = await driver.ok(op="receive", xml=xml)
                assert only_text(got["content"]) == "independent initiator 😀"
                assert got["prekeys"] == 99
                checks += 2
            packets = []
            for value in ("first 😀", "second", "third"):
                result = await driver.ok(op="send", jid=py.jid, deviceId=py.device_id, content=body(value))
                assert value not in result["xml"]
                packets.append(result["xml"])
            # First packet establishes the session. Remaining packets can arrive reversed.
            for index in (0, 2, 1):
                result = await py.receive(packets[index])
                assert only_text(result) == ("first 😀", "second", "third")[index]
                checks += 1
            try:
                await py.receive(packets[1])
            except Exception:
                checks += 1
            else:
                raise AssertionError("Independent client accepted replay")
            xml = await py.send(tt, own["deviceId"], body("independent reply 中"))
            got = await driver.ok(op="receive", xml=xml)
            assert only_text(got["content"]) == "independent reply 中"
            checks += 1
            replay = await driver.call(op="receive", xml=xml)
            assert not replay["ok"]
            checks += 1
            await driver.ok(op="reload")
            outgoing = []
            for text in ("after reload 0", "after reload 1", "after reload 2"):
                outgoing.append(await py.send(tt, own["deviceId"], body(text)))
            for index in (2, 0, 1):
                got = await driver.ok(op="receive", xml=outgoing[index])
                assert only_text(got["content"]) == f"after reload {index}"
                checks += 1
            rtt = f"<rtt xmlns='{RTT}' event='new' seq='7'><t> </t><w n='200'/><t>😀</t></rtt>"
            xml = (await driver.ok(op="send", jid=py.jid, deviceId=py.device_id, content=rtt))["xml"]
            got = (await py.receive(xml))[0]
            assert got[0].text == " " and got[1].get("n") == "200" and got[2].text == "😀"
            checks += 1
            xml = await py.send(tt, own["deviceId"], rtt)
            got = await driver.ok(op="receive", xml=xml)
            parsed = ET.fromstring(got["content"][0])
            assert parsed[0].text == " " and parsed[1].get("n") == "200"
            checks += 1
        print(f"PASS: {checks} complete C# <-> Twomemo 2.1.0 session/wire/SCE checks; both initiation directions")
    finally:
        await driver.close()


def connection_type():
    import slixmpp
    from slixmpp.xmlstream.handler import CoroutineCallback
    from slixmpp.xmlstream.matcher import MatchXPath

    # XML transport is deliberately separate from cryptography. Each account is
    # a real authenticated client; the Python peer uses unmodified Twomemo for
    # all identity, X3DH, key transport, Double Ratchet and payload operations.
    class Connection(slixmpp.ClientXMPP):
        def __init__(self, jid):
            super().__init__(jid, "omemo-local-fixture")
            self.enable_starttls = False
            self.enable_direct_tls = False
            self.enable_plaintext = True
            self.plugin["feature_mechanisms"].unencrypted_plain = True
            self.plugin["feature_mechanisms"].unencrypted_scram = True
            self.register_plugin("xep_0030")
            self.register_plugin("xep_0060")
            self.ready = asyncio.Event()
            self.messages = asyncio.Queue()
            self.add_event_handler("session_start", self.started)
            self.register_handler(CoroutineCallback("OMEMO2-bodyless",
                MatchXPath(f"{{{CLIENT}}}message/{{{OMEMO}}}encrypted"), self.received))
            self.add_event_handler("message_error", self.failed_message)

        async def started(self, _):
            self.send_presence()
            print("LIVE connected:", self.boundjid.full)
            self.ready.set()

        async def failed_message(self, message):
            raise RuntimeError("Live XMPP delivery error: " + str(message["error"]["condition"]))

        async def received(self, message):
            if message.xml.find(f"{{{OMEMO}}}encrypted") is not None:
                await self.messages.put(ET.tostring(message.xml, encoding="unicode"))

        async def publish(self, bundle_xml, device_id):
            devices = ET.Element(f"{{{OMEMO}}}devices")
            ET.SubElement(devices, f"{{{OMEMO}}}device", {"id": str(device_id)})
            for node, item, payload in ((OMEMO + ":devices", "current", devices),
                    (OMEMO + ":bundles", str(device_id), ET.fromstring(bundle_xml))):
                form = self.plugin["xep_0004"].make_form(ftype="submit")
                form.add_field(var="FORM_TYPE", ftype="hidden", value="http://jabber.org/protocol/pubsub#publish-options")
                form.add_field(var="pubsub#access_model", value="open")
                if node.endswith(":bundles"):
                    form.add_field(var="pubsub#max_items", value="max")
                await self.plugin["xep_0060"].publish(None, node, id=item, payload=payload, options=form, timeout=10)

        async def bundle(self, jid, device_id):
            reply = await self.plugin["xep_0060"].get_items(jid.split("/")[0], OMEMO + ":bundles",
                item_ids=[str(device_id)], timeout=10)
            bundle = reply.xml.find(f"{{http://jabber.org/protocol/pubsub}}pubsub/"
                f"{{http://jabber.org/protocol/pubsub}}items/"
                f"{{http://jabber.org/protocol/pubsub}}item/{{{OMEMO}}}bundle")
            assert bundle is not None, "Missing remote PEP bundle"
            return ET.tostring(bundle, encoding="unicode")

        async def deliver(self, destination, xml):
            message = ET.fromstring(xml)
            message.set("from", self.boundjid.full)
            message.set("to", destination.boundjid.full)
            self.send_raw(ET.tostring(message, encoding="unicode"))
            return await asyncio.wait_for(destination.messages.get(), 15)

    return Connection


async def live(host, port):
    Connection = connection_type()
    assert host == "127.0.0.1", "This fixture intentionally permits plaintext auth only on loopback"
    tt_jid, py_jid = "tt@localhost/omemo-audit", "python@localhost/omemo-audit"
    transport_tt, transport_py = Connection(tt_jid), Connection(py_jid)
    driver = await Dotnet().start()
    checks = 0
    try:
        await asyncio.wait_for(asyncio.gather(transport_tt.connect(host, port), transport_py.connect(host, port)), 15)
        await asyncio.wait_for(asyncio.gather(transport_tt.ready.wait(), transport_py.ready.wait()), 20)
        for initiator in ("dotnet", "twomemo"):
            own = await driver.ok(op="init", jid=tt_jid)
            peer = TwomemoClient(py_jid)
            peer_bundle = await peer.setup()
            await transport_tt.publish(own["bundle"], own["deviceId"])
            await transport_py.publish(peer_bundle, peer.device_id)
            # Fetch through the real PEP service, not the setup objects.
            fetched_py = await transport_tt.bundle(py_jid, peer.device_id)
            fetched_tt = await transport_py.bundle(tt_jid, own["deviceId"])
            await driver.ok(op="trust", jid=py_jid, deviceId=peer.device_id, bundle=fetched_py)
            peer.trust(tt_jid, own["deviceId"], fetched_tt)
            checks += 2
            if initiator == "twomemo":
                xml = await peer.send(tt_jid, own["deviceId"], body("independent live initiator 中"))
                wire = await transport_py.deliver(transport_tt, xml)
                got = await driver.ok(op="receive", xml=wire)
                assert only_text(got["content"]) == "independent live initiator 中" and got["prekeys"] == 99
                checks += 1
            for text in ("live TT to independent client 😀", "second live ratchet message"):
                xml = (await driver.ok(op="send", jid=py_jid, deviceId=peer.device_id, content=body(text)))["xml"]
                assert text not in xml
                wire = await transport_tt.deliver(transport_py, xml)
                assert only_text(await peer.receive(wire)) == text
                checks += 1
            xml = await peer.send(tt_jid, own["deviceId"], body("live independent reply \u2028middle"))
            wire = await transport_py.deliver(transport_tt, xml)
            got = await driver.ok(op="receive", xml=wire)
            assert only_text(got["content"]) == "live independent reply \u2028middle"
            checks += 1
            rtt = f"<rtt xmlns='{RTT}' event='new' seq='90'><t> </t><w n='200'/><t>live RTT 😀</t></rtt>"
            xml = (await driver.ok(op="send", jid=py_jid, deviceId=peer.device_id, content=rtt))["xml"]
            wire = await transport_tt.deliver(transport_py, xml)
            got = (await peer.receive(wire))[0]
            assert got[0].text == " " and got[1].get("n") == "200" and got[2].text == "live RTT 😀"
            checks += 1
            xml = await peer.send(tt_jid, own["deviceId"], rtt)
            wire = await transport_py.deliver(transport_tt, xml)
            got = await driver.ok(op="receive", xml=wire)
            parsed = ET.fromstring(got["content"][0])
            assert parsed[0].text == " " and parsed[1].get("n") == "200"
            checks += 1
        print(f"PASS: {checks} live XMPP/PEP/SCE/bodyless-RTT checks; C# and independent Slixmpp/Twomemo client; both initiation directions")
    finally:
        try:
            await asyncio.wait_for(asyncio.gather(transport_tt.disconnect(), transport_py.disconnect()), 5)
        except asyncio.TimeoutError:
            transport_tt.abort(); transport_py.abort()
        await driver.close()



async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--port", type=int, default=55323)
    args = parser.parse_args()
    await offline()
    if args.live:
        await live("127.0.0.1", args.port)


if __name__ == "__main__":
    asyncio.run(main())
