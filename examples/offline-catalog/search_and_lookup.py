"""Search and look up an application in the bundled fictional catalog."""

import argparse
import json
from pathlib import Path

from tokenforge_catalog import PublishedCatalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="path to a trusted native TokenForge executable")
    args = parser.parse_args()

    snapshot = Path(__file__).resolve().with_name("snapshot")
    revision = "0000000000000000000000000000000000000000"
    app_id = "00000000-0000-4000-8000-000000000001"
    catalog = PublishedCatalog(snapshot, revision, executable=args.executable)

    matches = catalog.search(name="Paper Lantern Archive", scopes=["Lantern.Read"])
    application = catalog.get_application(app_id)
    print(json.dumps({"search": matches, "lookup": application}, indent=2))


if __name__ == "__main__":
    main()
