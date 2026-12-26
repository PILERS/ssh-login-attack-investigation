"""Draw the timeline used in the incident report."""
from datetime import datetime

import matplotlib.pyplot as plt

from detect import parse

events = [e for e in parse(open("data/auth.log", errors="replace"), 2017)
          if e["ip"] == "24.151.103.17" and e["user"] == "elastic_user_0"
          and e["time"] >= datetime(2017, 3, 30, 15, 0)]
start = min(e["time"] for e in events)
minutes = lambda e: (e["time"] - start).total_seconds() / 60

failed = [e for e in events if e["type"] == "failed"]
success = next(e for e in events if e["type"] == "accepted")

fig, ax = plt.subplots(figsize=(8, 4))
ax.step([minutes(e) for e in failed], range(1, len(failed) + 1), where="post", color="#6b7c8c", lw=2)
ax.scatter([minutes(success)], [len(failed)], color="#c0392b", s=80, zorder=3)
ax.annotate("Login succeeds\n1 second after failure 147", (minutes(success), len(failed)),
            xytext=(-165, -105), textcoords="offset points", color="#c0392b", fontweight="bold",
            arrowprops={"arrowstyle": "-", "color": "#c0392b"})
ax.set_title("147 failed logins, then one that worked", loc="left", fontweight="bold")
ax.set_xlabel("Minutes since the first failed login (15:54:19)")
ax.set_ylabel("Failed logins so far")
ax.set_ylim(0, 165)
ax.spines[["top", "right"]].set_visible(False)
plt.tight_layout()
plt.savefig("images/attack_timeline.png", dpi=150)
