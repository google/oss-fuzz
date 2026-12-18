"""F2: string-valued vendor_ccs passes presubmit and makes pr_helper do substring
matching on the contributor's email."""
import os as _os
ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import os, sys, tempfile
sys.path.insert(0, ROOT + '/infra')
import presubmit, pr_helper

YAML = b'''homepage: "https://example.org"
language: c
primary_contact: "owner@example.org"
main_repo: "https://github.com/example/example"
vendor_ccs: "alice@example.com, security-team@vendor.example"
'''
with tempfile.TemporaryDirectory() as d:
  os.makedirs(os.path.join(d, 'projects', 'exampleproj'))
  path = os.path.join(d, 'projects', 'exampleproj', 'project.yaml')
  open(path, 'wb').write(YAML)
  checker = presubmit.ProjectYamlChecker(path)
  print('presubmit do_checks ->', checker.do_checks())

content = pr_helper._parse_project_yaml(YAML)
for email in ['e@example.com', 'm@vendor.example', '@', 'a', 'nobody@example.net']:
  print(f'is_known_contributor({email!r}) ->',
        pr_helper.is_known_contributor(content, email))

class FakeGithub:
  def get_project_yaml(self, _): return content
print(pr_helper._evaluate_project(FakeGithub(), 'projects/exampleproj', 'mallory',
                                  True, 'e@example.com'))
