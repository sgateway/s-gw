// Test-only preload: resolve one made-up hostname to 127.0.0.1 so a hostname bind can be
// exercised without editing the system hosts file.
const dns = require("node:dns");

const alias = process.env.SGW_TEST_DNS_ALIAS;
const originalLookup = dns.lookup;

dns.lookup = function lookupWithAlias(hostname, options, callback) {
  if (alias && hostname === alias) {
    return originalLookup.call(this, "127.0.0.1", options, callback);
  }
  return originalLookup.call(this, hostname, options, callback);
};
