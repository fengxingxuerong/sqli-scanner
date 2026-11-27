import dns from 'node:dns';

const lookup = dns.promises.lookup.bind(dns.promises);
dns.promises.lookup = async (hostname, ...args) => {
  if (String(hostname).endsWith('.invalid')) {
    const error = new Error(`getaddrinfo ENOTFOUND ${hostname}`);
    error.code = 'ENOTFOUND';
    throw error;
  }
  return lookup(hostname, ...args);
};
