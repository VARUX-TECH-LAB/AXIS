import sys,hashlib,json
from pathlib import Path
prefix=b"GOLDEN_PG id="
records=[]
for filename in sys.argv[1:]:
 lines=sorted(line[line.index(prefix):] for line in Path(filename).read_bytes().splitlines() if prefix in line)
 records.append({"file":filename,"count":len(lines),"sha256":hashlib.sha256(b"\n".join(lines)).hexdigest()})
print(json.dumps(records,indent=2))
