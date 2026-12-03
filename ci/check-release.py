#!/usr/bin/env python3
"""Check stable package identity and monotonic versionCode against a floor."""
import pathlib,re,sys
if len(sys.argv)!=3: raise SystemExit("usage: check-release.py badging.txt minimum-version-code")
s=pathlib.Path(sys.argv[1]).read_text()
m=re.search(r"^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'",s,re.M)
assert m, "missing package metadata"
package,code,name=m.groups()
assert package=="io.github.deniss8956.tgandroidastra",package
assert int(code)>=int(sys.argv[2]),"versionCode regression"
assert "-test" not in name
assert "application-debuggable" not in s,"debuggable release"
print("Stable package:",package,"versionCode:",code,"versionName:",name)
