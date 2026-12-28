# File Integrity Monitor

Records a SHA-256 hash of every file in a folder, then reports files added, modified or deleted.

## Run it

Needs Python 3.8 or later. No extra packages.

```bash
python3 fim.py init /path/to/folder
python3 fim.py check /path/to/folder
```

## How it works

`init` saves a baseline. `check` compares the folder against it and exits with code 1 if anything changed.

## Test

```bash
python3 -m unittest discover -s tests
```

## Limitations

The baseline is not protected against tampering, so keep it outside the watched folder. Symbolic links are skipped.

## Ideas to extend

- Run it on a schedule
- Sign the baseline
