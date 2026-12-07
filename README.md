# sigma-ssh-rules

Detection rules for attacks on Linux SSH servers, written in **[Sigma](https://sigmahq.io/)**, the open standard for SIEM detections. One Sigma rule converts into a query for Splunk, Elastic, Microsoft Sentinel, QRadar and more.

These rules turn what my [authlog-hunter](https://github.com/DAV0H/authlog-hunter) script finds into detections a real SOC could deploy.

## Rules

| Rule | Level | ATT&CK | Log source |
|------|-------|--------|-----------|
| [SSH Failed Password Login](rules/linux_auth/ssh_failed_password.yml) | low | T1110.001 | sshd |
| [SSH Login Attempt With Invalid Username](rules/linux_auth/ssh_invalid_user.yml) | low | T1110.001, T1110.003 | sshd |
| [Successful SSH Login Using A Password](rules/linux_auth/ssh_password_login_success.yml) | medium | T1078, T1021.004 | sshd |
| [Successful SSH Login As Root](rules/linux_auth/ssh_root_login_success.yml) | **high** | T1078.003, T1021.004 | sshd |
| [New Local User Account Created](rules/linux_auth/linux_new_local_user.yml) | medium | T1136.001 | auth |
| [User Added To Sudo Or Wheel Group](rules/linux_auth/linux_user_added_to_admin_group.yml) | **high** | T1098 | auth |
| [Repeated Sudo Password Failures](rules/linux_auth/linux_sudo_auth_failure.yml) | medium | T1548.003 | auth |
| [SSH Authorized Keys File Modified](rules/auditd/ssh_authorized_keys_modified.yml) | medium | T1098.004 | auditd |
| [SSH Brute Force From One Source](rules/correlations/ssh_brute_force.yml) | **high** | T1110.001 | correlation |
| [SSH Password Spraying Across Many Usernames](rules/correlations/ssh_password_spraying.yml) | **high** | T1110.003 | correlation |

The two **correlation rules** use Sigma's correlation format. They count events from the failed-password rule over time: 5 or more failures from one IP in 1 minute counts as brute force, and 3 or more usernames from one IP in 10 minutes counts as spraying.

## The attack these rules catch

The sample log in [`tests/sample_auth.log`](tests/sample_auth.log) is a full intrusion. Each step trips a rule:

| Time | What happened | Rule that fires |
|------|---------------|-----------------|
| 01:10:01 | Bot tries `admin`, `oracle` | Invalid Username, Failed Password, **Password Spraying** |
| 01:10:07 | Three fast guesses at `root` | Failed Password, **Brute Force** |
| 01:10:15 | Guess works: root logs in with a password | **Root Login**, Password Login |
| 01:11:02 | Attacker creates the backdoor user `sysupdate` | New Local User |
| 01:11:20 | Backdoor user gets sudo | **Added To Sudo Group** |

## Converting to your SIEM

Install the [sigma-cli](https://github.com/SigmaHQ/sigma-cli) and the backends you need:

```bash
pip install sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch
```

**Splunk**
```bash
sigma convert -t splunk --without-pipeline rules/linux_auth/
```
```
"Failed password for"
"to group 'sudo'" OR "to group 'wheel'" OR "to group 'admin'"
...
```

**Elastic (Lucene)**
```bash
sigma convert -t lucene --without-pipeline rules/auditd/
```
```
type:PATH AND name:*\/.ssh\/authorized_keys AND (nametype:(CREATE OR NORMAL))
```

**Correlation rule in Splunk**
```
"Failed password for"
| bin _time span=1m
| stats count as event_count by _time source.ip
| search event_count >= 5
```

In a real deployment, use a processing pipeline for your SIEM (`-p splunk_...` / `-p ecs_...`) so the field names match your data. The correlation rules expect `source.ip` and `user.name`, the field names used by Elastic's system module, so rename them to fit your environment.

## Testing

```bash
sigma check rules/            # syntax, ATT&CK tags, best practices
python3 tests/test_rules.py   # runs the keyword rules against the sample log
```
```
PASS  high   Successful SSH Login As Root                  1 hit(s), expected 1
PASS  high   User Added To Sudo Or Wheel Group             1 hit(s), expected 1
PASS  low    SSH Failed Password Login                     5 hit(s), expected 5
...
7/7 rules passed
```

A **GitHub Actions** workflow ([`.github/workflows/validate.yml`](.github/workflows/validate.yml)) runs all of this on every push.

## auditd setup for the authorized_keys rule

The authorized_keys rule needs Linux audit logging with a file watch:

```bash
sudo apt install auditd
echo '-w /root/.ssh/authorized_keys -p wa -k ssh_keys' | sudo tee -a /etc/audit/rules.d/ssh.rules
sudo augenrules --load
```

## Roadmap

- [ ] Correlation rule: password success after brute force (temporal ordered)
- [ ] Rules for `~/.bashrc` and cron persistence (auditd)
- [ ] Detection of SSH tunneling and port forwarding
- [ ] Submit the best rules upstream to [SigmaHQ](https://github.com/SigmaHQ/sigma)
