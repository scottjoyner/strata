"""Negative controls against disposable copies; never modify original evidence."""
import json,pathlib,shutil,sqlite3,tempfile
from cryptography.exceptions import InvalidSignature
import audit_checkpoint as a
P=pathlib.Path(__file__).resolve().parent
root=json.loads((P/'results.json').read_text())['config']['root']
cases=[('witness','DELETE FROM acks WHERE revision=1'),('witness','UPDATE operations SET checkpoint=\'{}\' WHERE revision=1'),('witness','UPDATE operations SET command=\'[]\' WHERE revision=1'),('witness','DELETE FROM entries WHERE id=(SELECT min(id) FROM entries)'),('witness','UPDATE blobs SET output=zeroblob(length(output)) WHERE hash=(SELECT min(hash) FROM blobs)'),('receiver','UPDATE mirror SET value=\'{}\'')]
for role,sql in cases:
    with tempfile.TemporaryDirectory() as td:
        b=pathlib.Path(td)
        for n in ('final-witness.db','final-receiver.db','results.json'):shutil.copyfile(P/n,b/n)
        with sqlite3.connect(b/('final-'+role+'.db')) as d:d.execute(sql)
        try:a.audit(b,root)
        except (AssertionError,KeyError,ValueError,InvalidSignature):print('PASS rejected:',sql)
        else:raise AssertionError('tampered evidence passed audit')
print('6/6 disposable archive tamper controls rejected')
