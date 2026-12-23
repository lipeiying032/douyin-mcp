#!/usr/bin/env python3
"""Real MCP stdio end-to-end check for douyin-mcp.

Runs initialize -> tools/list -> tools/call, asserts the required fields, and
writes the raw tool responses to test-output/live-evidence.json.
"""
import json
import os
import subprocess
import sys
import time

BINARY = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/douyin-mcp"
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "test-output",
    "live-evidence.json",
)


class Rpc:
    def __init__(self):
        self.p = subprocess.Popen(
            [BINARY],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.next_id = 1

    def send(self, obj):
        self.p.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
        self.p.stdin.flush()

    def recv(self):
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError("MCP server closed stdout: " + self.p.stderr.read())
        return json.loads(line)

    def request(self, method, params):
        rid = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        msg = self.recv()
        if msg.get("id") != rid:
            raise RuntimeError("unexpected JSON-RPC id: %r" % (msg,))
        return msg

    def notify(self, method, params=None):
        obj = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            obj["params"] = params
        self.send(obj)

    def call(self, name, arguments):
        msg = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in msg:
            raise RuntimeError("JSON-RPC error: %r" % (msg["error"],))
        result = msg["result"]
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise RuntimeError("tool %s failed: %s" % (name, text))
        return json.loads(text)

    def close(self):
        try:
            self.p.terminate()
            self.p.wait(timeout=5)
        except Exception:
            self.p.kill()


def main():
    rpc = Rpc()
    evidence = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "binary": BINARY,
        "protocol": "MCP stdio, newline-delimited JSON-RPC 2.0",
    }
    try:
        init = rpc.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "douyin-mcp-live-check", "version": "1.0"},
            },
        )
        rpc.notify("notifications/initialized")
        evidence["initialize"] = init["result"]
        assert init["result"]["capabilities"]["tools"]["listChanged"] is False

        tools = rpc.request("tools/list", {})
        names = [t["name"] for t in tools["result"]["tools"]]
        assert "search_videos" in names and "get_comments" in names
        evidence["tools_list"] = tools["result"]
        print("tools/list:", ", ".join(names))

        searches = {}
        for query, args in [
            ("猫", {"query": "猫"}),  # default limit = 10
            ("美食", {"query": "美食", "limit": 5}),
            ("旅行", {"query": "旅行", "limit": 5}),
        ]:
            started = time.time()
            data = rpc.call("search_videos", args)
            elapsed = round(time.time() - started, 1)
            assert data["count"] == len(data["videos"]) and data["count"] >= 1
            for v in data["videos"]:
                assert v["aweme_id"].isdigit()
                assert v["title"] and v["author"]
                assert isinstance(v["digg_count"], int) and isinstance(v["comment_count"], int)
                assert v["share_url"].startswith("https://www.douyin.com/video/")
                assert isinstance(v["create_time"], int)
            searches[query] = data
            evidence.setdefault("searches", []).append(
                {"query": query, "arguments": args, "elapsed_s": elapsed, "response": data}
            )
            first = data["videos"][0]
            print(
                "search %s: %d videos in %.1fs; first=%s %r by %s (digg=%d comments=%d)"
                % (
                    query,
                    data["count"],
                    elapsed,
                    first["aweme_id"],
                    first["title"][:36],
                    first["author"],
                    first["digg_count"],
                    first["comment_count"],
                )
            )

        # Pick one high-comment video from the cat search and one from the food
        # search, then read >= 10 real comments for each using a full URL.
        comment_sources = [("猫", searches["猫"]), ("美食", searches["美食"])]
        for label, search_data in comment_sources:
            candidates = sorted(
                search_data["videos"], key=lambda v: v["comment_count"], reverse=True
            )
            chosen = None
            comments = None
            for video in candidates[:4]:
                if video["comment_count"] < 10:
                    continue
                data = rpc.call("get_comments", {"video_id": video["share_url"], "limit": 10})
                if data["count"] >= 10:
                    chosen = video
                    comments = data
                    break
            assert comments is not None, "no video yielded 10 comments for " + label
            assert comments["total"] >= 10
            for c in comments["comments"]:
                assert "text" in c and c["user"]
                assert isinstance(c["digg_count"], int)
                assert isinstance(c["create_time"], int)
            evidence.setdefault("comments", []).append(
                {
                    "query": label,
                    "video": chosen,
                    "arguments": {"video_id": chosen["share_url"], "limit": 10},
                    "response": comments,
                }
            )
            print(
                "comments for %s (%s): %d/%d; first=%r by %s (digg=%d, ip=%s)"
                % (
                    label,
                    chosen["aweme_id"],
                    comments["count"],
                    comments["total"],
                    comments["comments"][0]["text"][:36],
                    comments["comments"][0]["user"],
                    comments["comments"][0]["digg_count"],
                    comments["comments"][0]["ip_label"],
                )
            )

        evidence["result"] = "PASS"
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            json.dump(evidence, f, ensure_ascii=False, indent=2)
        print("evidence:", OUT)
        print("LIVE-TEST-PASS")
    finally:
        rpc.close()


if __name__ == "__main__":
    main()
