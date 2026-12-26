# Investigating login attacks on a Linux server

I wrote a small detection tool, ran it on a real server log, and wrote up the most serious finding the way a security analyst would.

![147 failed logins, then one that worked](images/attack_timeline.png)

**Read the [incident report](INCIDENT_REPORT.md).**

## What I found

- **A possible account takeover.** 147 failed logins to one account in about 7 minutes, then a successful one a second later.
- **Constant background attacks.** 1,042 failed logins from 105 addresses in three and a half weeks. Half of them targeted `root`.
- **Simple counting misses attacks.** Linux squeezes identical lines into "message repeated 5 times". Counting lines finds 717 failures, but the real number is 1,042. My tool counts them properly.

## Detection rules

| Rule | Sets off when | Severity | MITRE ATT&CK |
|---|---|---|---|
| Login after brute force | A login works after 10 or more failures on the same account and address within 10 minutes | Critical | T1078 |
| Brute force | 10 or more failures from one address within 10 minutes | Medium | T1110.001 |
| New account | An account is created | Info | T1136.001 |

**Why 10 failures?** Alerting on any login that follows a failure gives 7 critical alerts, and 6 of them follow only one or two failures, which looks like normal typing mistakes. Waiting for 10 leaves the one that matters.

From 7,121 log lines, the tool raises 1 critical, 10 medium and 10 info alerts.

## Run it

The tool needs only Python. It reads the log and never changes it.

```bash
python detect.py data/auth.log
```

To run the tests: `pip install pytest`, then `python -m pytest`. To redraw the chart: `pip install matplotlib`, then `python chart.py`.

## Limits

- Slow attacks stay hidden. Many addresses here tried about 6 passwords and left, which is under the limit of 10. Lowering it to 5 would flag 101 addresses instead of 10.
- An attacker who switches address between guesses would also get past these rules.
- I tuned the rules on this one log. They need testing on others.

## Data

`data/auth.log` is a sample log published by [Elastic](https://github.com/elastic/examples/tree/master/Machine%20Learning/Security%20Analytics%20Recipes/suspicious_login_activity) under the Apache 2.0 license (copy in `data/`). Elastic says the log contains a suspicious pattern for people to find, so the main incident may have been staged.
