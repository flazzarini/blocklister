from importlib.resources import files


def get_changelog():
    return files(__package__).joinpath("changelog.txt").read_text(encoding="ascii")
