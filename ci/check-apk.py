#!/usr/bin/env python3
import sys, zipfile, pathlib
for name in sys.argv[1:]:
    with zipfile.ZipFile(name) as z:
        names=z.namelist()
        assert len(names)==len(set(names)), 'duplicate ZIP entry'
        assert z.testzip() is None, 'CRC mismatch'
        assert all(not pathlib.PurePosixPath(n).is_absolute()
                   and '..' not in pathlib.PurePosixPath(n).parts for n in names)
        assert names.count('AndroidManifest.xml')==1
        assert 'classes.dex' in names
        assert not any(n.startswith('lib/') or n.endswith(('.so','.jar','.apk','.aar')) for n in names)
        print(f'{name}: structure passed; {len(names)} entries, no native libraries')
