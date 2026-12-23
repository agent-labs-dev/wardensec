// The standalone signer reads the signed target using only the data in the signing link.
export const DEFEND_TARGET_JS = String.raw`  var TARGET_ARN = {
    'iam.role': /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/[A-Za-z0-9_+=.@/-]{1,192}$/,
    'iam.user': /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:user\/[A-Za-z0-9_+=.@/-]{1,192}$/,
    'iam.access_key': /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:user\/[A-Za-z0-9_+=.@/-]{1,192}$/,
    'ec2.instance': /^arn:aws(-[a-z]+)*:ec2:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:instance\/i-[0-9a-f]{8,17}$/,
    's3.bucket': /^arn:aws(-[a-z]+)*:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
    'ecs.task': new RegExp(DEFEND.task_arn),
    'wafv2.ipset': /^arn:aws(-[a-z]+)*:wafv2:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:(regional|global)\/ipset\/wardensec-block-v[46]\/[0-9a-f-]{36}$/,
    'ec2.snapshot': /^arn:aws(-[a-z]+)*:ec2:[a-z]{2}(-[a-z]+)+-[0-9]::snapshot\/snap-[0-9a-f]{8,17}$/,
    'ec2.image': /^arn:aws(-[a-z]+)*:ec2:[a-z]{2}(-[a-z]+)+-[0-9]::image\/ami-[0-9a-f]{8,17}$/,
    'elbv2.listener': new RegExp(DEFEND.listener_arn),
    'eks.access_entry': /^arn:aws(-[a-z]+)*:eks:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:access-entry\/[A-Za-z0-9_.@/+=-]{1,200}$/
  };
  var PINS = {
    'iam.role': ['unique_id'], 'iam.user': ['unique_id'], 'iam.access_key': ['unique_id', 'key_id'],
    'ecs.task': [], 'wafv2.ipset': ['ipset_id', 'address'], 'ec2.snapshot': ['snapshot_id'], 'ec2.image': ['image_id'],
    'elbv2.listener': ['tls_before', 'tls_policy', 'tls_clients'],
    'ec2.instance': ['instance_id'], 's3.bucket': ['bucket'], 'eks.access_entry': ['cluster', 'principal_arn']
  };
  var PIN_LABELS = {
    unique_id: 'Unique id', key_id: 'Access key', instance_id: 'Instance', bucket: 'Bucket', cluster: 'Cluster',
    ipset_id: 'WAF IP set', address: 'Address', snapshot_id: 'EBS snapshot', image_id: 'AMI',
    principal_arn: 'Principal', tls_before: 'Current policy', tls_policy: 'Proposed policy', tls_clients: 'Tested client profiles'
  };
  var PIN_KEYS = Object.keys(PIN_LABELS);
  // One canonical host of the block set's family. IPv6 compresses the first longest run of two or more zeros.
  function dHost(address, v6) {
    if (!v6) {
      var bytes = dStr(address, /^[0-9.]{7,15}\/32$/).slice(0, -3).split('.');
      if (bytes.length !== 4 || bytes.some(function (x) { return !/^(0|[1-9][0-9]{0,2})$/.test(x) || Number(x) > 255; })) no('bad_field');
      return;
    }
    var halves = dStr(address, /^[0-9a-f:]{2,39}\/128$/).slice(0, -4).split('::');
    if (halves.length > 2) no('bad_field');
    var head = halves[0] ? halves[0].split(':') : [];
    var tail = halves[1] ? halves[1].split(':') : [];
    var fill = 8 - head.length - tail.length;
    if (halves.length === 1 ? fill !== 0 : fill < 2) no('bad_field');
    var groups = head.concat(new Array(fill).fill('0'), tail);
    var start = -1, best = 1;
    for (var i = 0; i < groups.length; i++) {
      if (!/^(0|[1-9a-f][0-9a-f]{0,3})$/.test(groups[i])) no('bad_field');
      if (groups[i] !== '0') continue;
      var j = i;
      while (groups[j] === '0') j++;
      if (j - i > best) { start = i; best = j - i; }
      i = j - 1;
    }
    if (fill === 0 ? start !== -1 : start !== head.length || best !== fill) no('bad_field');
  }
  // For each of these actions the operations all name the same resource. Check that the target the
  // approver sees matches its immutable binding, including the particular host being blocked.
  function dTargetBinding(v, act) {
    var t = v.target, b = v.binding, row = DEFEND.bindings[act];
    var types = ['ecs.task', 'wafv2.ipset', 'ec2.snapshot', 'ec2.image'];
    if (types.indexOf(t.type) < 0 && types.indexOf(row.target) < 0) return;
    var identity = t.type === 'wafv2.ipset' ? t.arn + '@' + t.address : t.snapshot_id || t.image_id || t.arn;
    if (row.target !== t.type || b.target_identity !== identity || b.inverse_rule !== row.inverse ||
        b.forward.length !== row.steps.length || b.forward.some(function (op, i) {
          return op.op !== row.steps[i] || op.resource_arn !== t.arn || op.account !== t.account || op.region !== t.region;
        })) no('bad_field');
    var p = b.forward[0].params;
    if (t.type === 'wafv2.ipset' && p.Address !== t.address) no('bad_field');
    if (t.type !== 'ecs.task') return;
    if (v.time_box_s > 3600 || v.effective !== 'partial') no('bad_field');
    if (own(v, 'act') ? v['class'] !== 'critical' || v.tranche !== 'held' : canonical(v.info.prior) !== canonical(p)) no('bad_field');
    dObj(p, ['GroupId', 'InterfaceId', 'Address', 'IngressId', 'FromPort', 'ToPort', 'EgressId'], []);
    dStr(p.GroupId, /^sg-[0-9a-f]{17}$/);
    dStr(p.InterfaceId, /^eni-[0-9a-f]{17}$/);
    dStr(p.Address, /^(?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\./);
    dHost(p.Address + '/32', false);
    dStr(p.IngressId, /^sgr-[0-9a-f]{17}$/);
    if (p.EgressId !== null && dStr(p.EgressId, /^sgr-[0-9a-f]{17}$/) === p.IngressId) no('bad_field');
    dInt(p.FromPort, 1, 65535);
    dInt(p.ToPort, p.FromPort, 65535);
  }
  function dTarget(v) {
    if (isObject(v) && v.cloud === 'k8s') {
      dObj(v, ['cloud', 'cluster_arn', 'kind', 'name', 'uid'], ['namespace']);
      dStr(v.cluster_arn, DP.arn);
      var kind = dOne(v.kind, DEFEND.k8s_kinds);
      if (own(v, 'namespace')) dStr(v.namespace, DP.dnsLabel);
      if ((kind === 'Node') === own(v, 'namespace')) no('bad_field');
      dStr(v.name, DP.dnsSubdomain);
      dStr(v.uid, DP.uuid);
      return v;
    }
    dObj(v, ['cloud', 'account', 'region', 'type', 'arn'], PIN_KEYS);
    if (v.cloud !== 'aws') no('bad_field');
    dStr(v.account, DP.account);
    if (v.region !== 'global') dStr(v.region, DP.region);
    var type = dOne(v.type, DEFEND.aws_types);
    var arn = dStr(v.arn, DP.arn);
    if (arn.length > 256 || !TARGET_ARN[type].test(arn)) no('bad_field');
    var parts = arn.split(':');
    if (type === 's3.bucket') {
      if (arn !== arn.replace(/:::.*$/, ':::' + String(v.bucket))) no('bad_field');
    } else if (type === 'ec2.snapshot' || type === 'ec2.image') {
      // EC2 omits the owner from these ARNs. The resource id and Region must agree with the signed pins.
      var id = type === 'ec2.snapshot' ? dStr(v.snapshot_id, /^snap-[0-9a-f]{8,17}$/) : dStr(v.image_id, /^ami-[0-9a-f]{8,17}$/);
      if (parts[4] !== '' || parts[3] !== v.region || !arn.endsWith('/' + id)) no('bad_field');
    } else if (parts[4] !== v.account) no('bad_field');
    if (type === 'ecs.task' && (parts[3] !== v.region || /:task\/warden/i.test(arn))) no('bad_field');
    if (type === 'wafv2.ipset') {
      dStr(v.ipset_id, /^[0-9a-f-]{36}$/);
      if (parts[3] !== v.region || !arn.endsWith('/' + v.ipset_id)) no('bad_field');
      dHost(v.address, arn.indexOf('/wardensec-block-v6/') >= 0);
    }
    if (type === 'ec2.instance' && (parts[3] !== v.region || arn.slice(-(':instance/' + String(v.instance_id)).length) !== ':instance/' + String(v.instance_id))) no('bad_field');
    PIN_KEYS.forEach(function (k) { if ((PINS[type].indexOf(k) >= 0) !== own(v, k)) no('bad_field'); });
    if (own(v, 'unique_id')) {
      dStr(v.unique_id, DP.uniqueId);
      if ((v.unique_id.slice(0, 4) === 'AROA') !== (type === 'iam.role')) no('bad_field');
    }
    if (own(v, 'key_id')) dStr(v.key_id, DP.keyId);
    if (own(v, 'instance_id')) dStr(v.instance_id, DP.instanceId);
    if (own(v, 'bucket')) dStr(v.bucket, DP.bucket);
    if (own(v, 'cluster')) dStr(v.cluster, DP.cluster);
    if (own(v, 'principal_arn')) dStr(v.principal_arn, DP.arn);
    if (type === 'elbv2.listener') {
      var kind = TARGET_ARN[type].exec(arn)[1] === 'app' ? 'application' : 'network';
      if (parts[3] !== v.region || v.tls_before === v.tls_policy) no('bad_field');
      dStr(v.tls_before, new RegExp(DEFEND.ssl_policy));
      dOne(v.tls_policy, DEFEND.listener_policies[kind]);
      dList(v.tls_clients, 1, 16, function (client) { dStr(client, new RegExp(DEFEND.tls_client)); });
      if (new Set(v.tls_clients).size !== v.tls_clients.length) no('bad_field');
    }
    var global = type.slice(0, 4) === 'iam.' || type === 's3.bucket';
    if (global !== (v.region === 'global')) no('bad_field');
    return v;
  }
`;
