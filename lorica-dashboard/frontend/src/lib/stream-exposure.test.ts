import { describe, expect, it } from 'vitest';

import { isExposedUdpListenAddress, udpStreamNeedsSourceLimit } from './stream-exposure';
import { STREAM_UDP_EXPOSURE_VECTORS, STREAM_UDP_LISTEN_ADDRESS_VECTORS } from './stream-vocabulary.generated';

describe('the UDP listen-address rule (D6)', () => {
  // Each address with what lorica-config's `is_unexposed_udp_listen_address`
  // answers for it, rendered from Rust.
  it.each(STREAM_UDP_LISTEN_ADDRESS_VECTORS)('reads $address as Rust does: exposed $exposed', ({ address, exposed }) => {
    expect(isExposedUdpListenAddress(address)).toBe(exposed);
  });

  // Each stream shape with whether `udp_exposure_check` refuses it.
  it.each(STREAM_UDP_EXPOSURE_VECTORS)(
    'refuses $listen_address with allowlist $source_allow_cidrs and cap $source_session_cap exactly when Rust does ($refused)',
    ({ listen_address, source_allow_cidrs, source_session_cap, refused }) => {
      expect(udpStreamNeedsSourceLimit(listen_address, source_allow_cidrs, source_session_cap)).toBe(refused);
    },
  );

  it('never counts a text that is no address as safe', () => {
    for (const text of ['', 'localhost', '[::1]', '127.0.0.1:53', 'fe80::1%eth0', ' 10.0.0.1']) {
      expect(isExposedUdpListenAddress(text), text).toBe(true);
      expect(udpStreamNeedsSourceLimit(text, [], null), text).toBe(true);
    }
  });
});
