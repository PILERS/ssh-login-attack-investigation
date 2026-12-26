# Incident report: possible account takeover by password guessing

| | |
|---|---|
| **Severity** | Critical until the account owner confirms the login |
| **Account** | `elastic_user_0` |
| **Source address** | `24.151.103.17` |
| **Server** | `ip-10-77-20-248` (Linux, SSH open to the internet) |
| **Time** | March 30, 15:54:19 to 16:01:37 (server time) |
| **MITRE ATT&CK** | T1110.001 Password Guessing, T1078 Valid Accounts |

## Summary

One address failed to log in to `elastic_user_0` 147 times in just over 7 minutes. One second after the last failure, the login worked. The session lasted about one second, and the log shows no admin commands from the account.

![Timeline of the attack](images/attack_timeline.png)

## Timeline

| Time | What happened |
|---|---|
| Mar 29, 10:36 | Ten accounts created: `elastic_user_0` to `elastic_user_9` |
| Mar 29, 14:28 | First normal login to `elastic_user_0` from this same address |
| Mar 30, 15:51 | Normal login to `elastic_user_5` from this address |
| Mar 30, 15:54:19 | First failed login to `elastic_user_0` |
| Mar 30, 16:01:35 | Failed login number 147 |
| Mar 30, 16:01:36 | **Login succeeds** |
| Mar 30, 16:01:37 | Session closes. No later logins from this address |

## Is it a real attack?

| Points to an attack | Points to something harmless |
|---|---|
| 147 failures at a steady pace of about 20 a minute, which looks like a script | The same address had logged in to all ten accounts normally before this |
| Success came right after the failures | The session closed after about a second, with no admin commands |
| Only one account was targeted | It could be a broken or test script with an old password |

**My conclusion:** the log alone cannot settle it. A password-guessing script that gets in looks exactly like this, so I would treat the account as compromised until its owner explains the activity.

## What I would do

**Now**
1. Lock `elastic_user_0`, end its sessions and change its password.
2. Ask the owner whether they ran a script at that time.
3. Check the other nine accounts, since this address has logged in to all of them.
4. Look at what the log cannot show: shell history, new files, scheduled jobs and SSH keys.

**Next**
1. Turn off password logins and use SSH keys. This stops password guessing completely.
2. Allow SSH only through a VPN or from known addresses.
3. Block addresses after repeated failures with a tool such as fail2ban.

## What else was going on

The server took 1,042 failed logins from 105 addresses over the period. `root` was the top target with 532. No `root` login over SSH succeeded. Nine other addresses set off the brute-force rule, and none of them got in.

## What I could not check

- `auth.log` shows logins and admin commands, not everything a user does.
- The log leaves out the year. I used 2017, based on the source.
- I did not look up who owns the addresses, because ownership today may differ from 2017.
