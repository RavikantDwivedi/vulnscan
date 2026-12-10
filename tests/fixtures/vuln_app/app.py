import hashlib, pickle, subprocess, os, yaml, requests, sqlite3

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
password = "SuperSecret123"

def run(cmd, data, name):
    eval(cmd)
    subprocess.run(cmd, shell=True)
    os.system(cmd)
    pickle.loads(data)
    yaml.load(data)
    yaml.load(data, Loader=yaml.SafeLoader)  # safe: must NOT be flagged
    hashlib.md5(data)
    requests.get("https://x", verify=False)
    sqlite3.connect(":memory:").execute(f"SELECT * FROM users WHERE name = '{name}'")
    sqlite3.connect(":memory:").execute("SELECT * FROM users WHERE name = ?", (name,))  # safe
