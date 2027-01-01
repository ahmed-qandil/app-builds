import glob, os, sys
import xml.etree.ElementTree as ET

files = glob.glob('app/build/test-results/**/*.xml', recursive=True)
tests = failures = errors = skipped = 0
failed = []
for f in files:
    try:
        root = ET.parse(f).getroot()
    except ET.ParseError:
        continue
    for suite in ([root] if root.tag == 'testsuite' else root.iter('testsuite')):
        tests += int(suite.get('tests', 0))
        failures += int(suite.get('failures', 0))
        errors += int(suite.get('errors', 0))
        skipped += int(suite.get('skipped', 0))
    for case in root.iter('testcase'):
        if case.find('failure') is not None or case.find('error') is not None:
            failed.append('%s.%s' % (case.get('classname'), case.get('name')))

print('test result files: %d' % len(files))
print('tests: %d, failed: %d, errors: %d, skipped: %d' % (tests, failures, errors, skipped))
for name in failed:
    print('  FAILED: %s' % name)
if tests == 0:
    print('no test results: the test task did not run')
    sys.exit(1)
if failures or errors:
    print('unit tests failed')
    sys.exit(1)
print('gate passed')
