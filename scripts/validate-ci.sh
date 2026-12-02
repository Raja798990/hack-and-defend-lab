#!/usr/bin/env bash
# local sanity check for the CI security setup. no docker needed.
# checks the workflow yaml parses, has the jobs we expect, and that the
# zap rules file is well formed. run it before pushing.
set -euo pipefail
cd "$(dirname "$0")/.."

wf=.github/workflows/security.yml
rules=.zap/rules.tsv

echo "checking $wf parses as yaml"
ruby -ryaml -e "YAML.load_file('$wf')"
echo "  ok"

echo "checking the expected jobs exist"
for j in semgrep zap gate; do
  if ruby -ryaml -e "exit(YAML.load_file('$wf')['jobs'].key?('$j') ? 0 : 1)"; then
    echo "  $j: ok"
  else
    echo "  $j: MISSING"; exit 1
  fi
done

echo "checking $rules has a valid action in column 2"
awk -F'\t' '
  /^#/ || NF==0 { next }
  NF < 2 { print "  bad line " NR ": " $0; bad=1; next }
  $2!="WARN" && $2!="FAIL" && $2!="IGNORE" { print "  bad action on line " NR ": [" $2 "]"; bad=1 }
  END { if (bad) exit 1 }
' "$rules"
echo "  ok"

echo "all checks passed"
