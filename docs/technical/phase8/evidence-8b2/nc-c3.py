"""Removes the portal-name byte binding from mint_execute."""
from pathlib import Path
p = Path("src/pgwire/upstream_permit.rs")
s = p.read_text()
old = """    let body = frame_body(bytes, b'E')?;
    let (portal, _) = cstring(body)?;
    if ascii(portal) != Some(portal_name) {
        return Err(PermitError::ByteMismatch);
    }"""
assert old in s, "nc-c3 anchor"
p.write_text(s.replace(old, "    let body = frame_body(bytes, b'E')?;\n    let _ = (body, portal_name);", 1))
print("nc-c3 patch applied")
