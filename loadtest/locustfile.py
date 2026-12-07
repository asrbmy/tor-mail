"""Locust scenario for Tor-Mail. WRITTEN, NOT RUN: no numbers come from this file.

    pip install locust
    python -m scripts.loadgen_accounts --base http://127.0.0.1:8000 --pairs 50 --out loadtest/accounts.json
    locust -f loadtest/locustfile.py --host http://127.0.0.1:8000 --users 100 --spawn-rate 5

Each simulated user logs in as one of the prepared accounts, then does what the web client does: list chats, send opaque
ciphertext-shaped messages to its peer, long-poll for changes and fetch new messages. Run against a TEST server with raised rate limits.
It exercises the API only: no browser, no OpenPGP cost, no Tor latency (all of which add to real use)."""
import itertools
import json
import os
import random
import uuid

from locust import HttpUser, between, task

ACCOUNTS = json.load(open(os.environ.get("TORMAIL_LOAD_ACCOUNTS", os.path.join(os.path.dirname(__file__), "accounts.json")), encoding="utf-8"))
_next = itertools.count()
CT = "-----BEGIN PGP MESSAGE-----\n\n{}\n-----END PGP MESSAGE-----"


class ChatUser(HttpUser):
    wait_time = between(0.5, 2.0)

    def on_start(self):
        acct = ACCOUNTS[next(_next) % len(ACCOUNTS)]
        r = self.client.post("/api/auth/login", json={"username": acct["username"], "password": acct["password"]}, name="login")
        r.raise_for_status()
        self.h = {"X-CSRF-Token": r.json()["csrf_token"]}
        chats = self.client.get("/api/chats", name="list_chats").json()
        # the chat with our peer: direct chats list the other member
        self.chat = next(c for c in chats["items"] if any(m["username"] == acct["peer"] for m in c["members"]))
        self.last_seq, self.cursor = self.chat["last_seq"], None

    @task(3)
    def send(self):
        cid = uuid.uuid4().hex
        self.client.post(f"/api/chats/{self.chat['id']}/messages", headers=self.h, name="send",
                         json={"ciphertext": CT.format(cid), "members_version": self.chat["members_version"], "blob_ids": [], "client_id": cid})

    @task(4)
    def long_poll_and_fetch(self):
        q = "/api/chats?wait=5" + (f"&after={self.cursor}" if self.cursor else "")
        r = self.client.get(q, name="longpoll(<=5s)")
        if r.ok:
            self.cursor = r.json().get("cursor") or self.cursor
        m = self.client.get(f"/api/chats/{self.chat['id']}/messages?after_seq={self.last_seq}&limit=100", name="fetch_messages")
        if m.ok and m.json()["items"]:
            self.last_seq = m.json()["items"][-1]["seq"]

    @task(1)
    def list_chats(self):
        self.client.get("/api/chats", name="list_chats")

    @task(1)
    def inbox(self):
        self.client.get("/api/mailbox/inbox", name="list_inbox")
