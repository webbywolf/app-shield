"""Demo fixture. An invented worker service. No value in this file is real."""
import logging
import sqlite3

import requests
from flask import Flask, request

app = Flask(__name__)
log = logging.getLogger("worker")

UPSTREAM_API_KEY = "fixture-only-1111-not-a-real-value"  # plant:SEC002
FEED_URL = "http://feed.shield-demo.invalid/items"  # plant:NET001


def fetch_feed(token):
    log.info("calling feed with token %s", token)  # plant:LOG001
    return requests.get(FEED_URL, verify=False, timeout=10)  # plant:NET003


def summarise(page_text):
    messages = [{"role": "system", "content": f"Summarise this page: {page_text}"}]  # plant:LLM001
    return messages



@app.post("/internal/grant")  # plant:API001
def grant():
    data = request.get_json()
    if data.get("is_admin"):  # plant:ENT002
        log.info("admin grant")
    db = sqlite3.connect("demo.db")
    db.execute(f"UPDATE accounts SET credits = credits + 10 WHERE id = '{data['id']}'")  # plant:SQL001
    return {"ok": True}


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # plant:REL001
