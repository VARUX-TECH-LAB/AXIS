"""Repeat the CI driver job with the opaque rule added to its custom policy.
Original test files stay unchanged. Load with pytest -p axis_8b0_driver_plugin.
"""
import json,hashlib

def pytest_collection_modifyitems(items):
    for item in items:
        module=item.module
        if not hasattr(module,'write_policy') or getattr(module,'_axis_8b0_wrapped',False):
            continue
        original=module.write_policy
        def write_policy(directory,original=original):
            manifest_path=original(directory)
            manifest=json.loads(manifest_path.read_text())
            policy_path=directory/manifest['active_policy']
            policy=json.loads(policy_path.read_text())
            rules=policy['write_rules']
            rule={'id':'baseline.function.opaque_approval','enabled':True,'match':{'risk_signals':['opaque_function_call']},'decision':'REQUIRE_APPROVAL','reason_code':'function_call_requires_approval','approval':{'approver_group':'dba_oncall','timeout_sec':900,'quorum':1}}
            policy['write_rules']=[r for r in rules if r['decision']=='BLOCK']+[rule]+[r for r in rules if r['decision']!='BLOCK']
            data=json.dumps(policy,sort_keys=True,separators=(',',':')).encode()
            policy_path.write_bytes(data)
            manifest['sha256']=hashlib.sha256(data).hexdigest()
            manifest_path.write_text(json.dumps(manifest,indent=2))
            return manifest_path
        module.write_policy=write_policy
        module._axis_8b0_wrapped=True
