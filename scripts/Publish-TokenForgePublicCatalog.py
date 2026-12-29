"""Review and publish one exact commit of the public split catalog."""

import argparse
import subprocess
import sys

from tokenforge_lib.catalog_publication import publish, review
from tokenforge_lib.catalog_review import canonical_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--expected-parent', required=True)
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--approved-review-sha256', help='Publish using the exact independently reviewed digest')
    args = parser.parse_args()
    try:
        if args.approved_review_sha256 is None:
            sys.stdout.buffer.write(review(args.repo, args.expected_parent, args.candidate))
        else:
            result = publish(args.repo, args.expected_parent, args.candidate, args.approved_review_sha256)
            sys.stdout.buffer.write(canonical_json(result))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
