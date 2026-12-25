import hashlib


def make_etag(content):
    """Short cache key for a page. Not used for security."""
    return hashlib.md5(content, usedforsecurity=False).hexdigest()


def file_checksum(path):
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(8192), b""):
            sha.update(block)
    return sha.hexdigest()


if __name__ == "__main__":
    print(make_etag(b"<html>hello</html>"))
    print(file_checksum(__file__))
