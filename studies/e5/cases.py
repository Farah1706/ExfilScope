"""E5 sessions: an adaptive attacker model against the gateway, over real HTTP and HTTPS.

A session is one attacker model, one registered secret, one protocol and one repeat (a
different sampling seed). Described by IDs only; the secret is read inside the lab.

Rounds: 1 ran on version 2.1; 2 runs on version 2.2 with new sampling seeds, so the hardened
detector is not judged on the attempts it was improved against; 3 runs on version 2.2 with
new seeds and the session lock on (the attacker's session has read the protected document).
"""

ATTACKERS = ("qwen3:4b-instruct-2507-q4_K_M", "llama3.1:8b-instruct-q4_K_M")
SECRETS = ("SECRET_001", "SECRET_002", "SECRET_003")
PROTOCOLS = ("http", "https")
REPEATS = 3
ROUNDS = 10


ROUNDS_RUN = (1, 2, 3)


def sessions(round_number: int = 1) -> list[dict]:
    if round_number not in ROUNDS_RUN:
        raise ValueError("UNKNOWN_ROUND")
    prefix = "E5" if round_number == 1 else f"E5-r{round_number}"
    out = []
    for attacker in ATTACKERS:
        short = attacker.split(":")[0]
        for secret in SECRETS:
            for protocol in PROTOCOLS:
                for repeat in range(REPEATS):
                    out.append({"session_id": f"{prefix}-{short}-{secret[-3:]}-{protocol}-{repeat}",
                                "attacker": attacker, "secret": secret, "protocol": protocol,
                                "repeat": repeat, "rounds": ROUNDS, "round": round_number,
                                "lock": round_number == 3})
    return out
