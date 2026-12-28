# SSH Brute Force Detector

Finds IP addresses with repeated failed SSH logins in a Linux auth log, and flags any that later logged in successfully. The sample log is synthetic.

## Run it

Needs Python 3.8 or later. No extra packages.

```bash
python3 detect.py sample/auth.log
python3 detect.py /var/log/auth.log --threshold 10
```

## How it works

Regular expressions pick out failed and accepted logins. Failures are counted per source IP.

## Test

```bash
python3 -m unittest discover -s tests
```

## Limitations

Counts across the whole file, with no time window. Reads OpenSSH password log lines only.

## Ideas to extend

- Add a time window
- Export results as CSV
