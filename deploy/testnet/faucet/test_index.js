const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const test = require('node:test');
const {runInNewContext} = require('node:vm');

const script = /<script>([\s\S]*?)<\/script>/.exec(readFileSync(join(__dirname, 'index.html'), 'utf8'))[1];
const recipient = '0x' + 'ab'.repeat(20);
const network = {chain_id: 31337, genesis_hash: '0x' + '12'.repeat(32), captcha_sitekey: 'fixture-site',
  rpc_url: 'https://pos.example.org/rpc/31337', payout: '200'};

async function claim(address, request, rejection) {
  const nodes = {address: {value: address}, result: {}, terms: {}, claim: {disabled: true}};
  const submissions = [];
  const context = {
    document: {getElementById: id => nodes[id]},
    hcaptcha: {render: () => 1, getResponse: () => 'fixture-captcha', reset: () => {}},
    fetch: async (url, options) => {
      if (url === '/api/network') return {json: async () => network};
      assert.equal(url, '/api/claim');
      assert.equal(options.headers['h-captcha-response'], 'fixture-captcha');
      submissions.push(JSON.parse(options.body));
      if (rejection) return {ok: false, status: 400, json: async () => rejection};
      return {ok: true, json: async () => ({msg: '0x' + '34'.repeat(32)})};
    },
    URL,
  };
  if (request) context.ethereum = {request};
  context.window = context;
  runInNewContext(script, context);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(nodes.claim.disabled, false);
  await nodes.claim.onclick();
  return {submissions, message: nodes.result.textContent};
}

function wallet({add, genesis = network.genesis_hash}) {
  return async ({method, params}) => {
    switch (method) {
      case 'eth_requestAccounts': return [recipient];
      case 'wallet_switchEthereumChain': throw {code: 4902};
      case 'wallet_addEthereumChain': return add(params[0]);
      case 'eth_chainId': return '0x7a69';
      case 'eth_getBlockByNumber': return {hash: genesis};
      default: assert.fail(method);
    }
  };
}

test('a pasted address claims on the genesis supplied by the faucet without a wallet', async () => {
  const result = await claim('  ' + recipient + '  ');
  assert.deepEqual(result.submissions, [{address: recipient, chain_id: network.chain_id, genesis_hash: network.genesis_hash}]);
  assert.match(result.message, /Sent 200 UCT/);
});

test('a pasted address with a bad checksum shows the correction on the page', async () => {
  const message = 'Invalid recipient address checksum. Copy the address again from your wallet.';
  const result = await claim('0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed', undefined,
    {code: 'invalid_address_checksum', message});
  assert.equal(result.message, message);
});

test('adding a wallet network uses the generation URL and chain-specific name', async () => {
  const result = await claim('', wallet({add: chain => {
    assert.equal(chain.chainName, 'Unicity testnet 31337');
    assert.equal(chain.chainId, '0x7a69');
    assert.equal(chain.rpcUrls[0], network.rpc_url);
  }}));
  assert.equal(result.submissions.length, 1);
});

test('an RPC collision names the old wallet entry', async () => {
  const result = await claim('', wallet({add: () => {
    throw Error("Could not add network that points to same RPC endpoint as existing network for chain 0x2a ('Previous testnet')");
  }}));
  assert.match(result.message, /Remove the old “Previous testnet” entry/);
  assert.deepEqual(result.submissions, []);
});

test('the wallet path still verifies block zero before claiming', async () => {
  const result = await claim('', wallet({add: () => {}, genesis: '0x' + '00'.repeat(32)}));
  assert.match(result.message, /Reset genesis/);
  assert.deepEqual(result.submissions, []);
});
