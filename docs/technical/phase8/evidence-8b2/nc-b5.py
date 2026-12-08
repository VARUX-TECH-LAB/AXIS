"""Removes the Bind permit to show the count-equality test notices."""
from pathlib import Path
p = Path("src/pgwire/session.rs")
s = p.read_text()
start = s.index("        let permit = mint_bind(\n            &sealed,\n            &bind.portal_name,")
end = s.index("        backend.send(permit).await?;", start) + len("        backend.send(permit).await?;")
s = s[:start] + "        let _ = &sealed;\n" + s[end:]
p.write_text(s)
print("nc-b5 patch applied")
