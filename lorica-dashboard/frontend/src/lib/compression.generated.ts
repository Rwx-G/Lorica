// Rendered from lorica-config's `CompressionEncoding` by
// lorica-api/tests/compression_fixture.rs, which prints the whole file as it must
// read when the committed one differs. Replace the file with that output; never
// edit it by hand.

/** A content coding a route may compress with, as its `Content-Encoding` token. */
export type CompressionEncoding = 'gzip' | 'br' | 'zstd';

/** The route field holding one encoding's level. */
export type CompressionLevelField = 'compression_gzip_level' | 'compression_brotli_level' | 'compression_zstd_level';

/** One encoding: its token, the field holding its level, and the levels it accepts. */
export interface CompressionEncodingSpec {
  readonly token: CompressionEncoding;
  readonly levelField: CompressionLevelField;
  readonly minLevel: number;
  readonly maxLevel: number;
}

/** Every encoding, in the order a route prefers them by default. */
export const COMPRESSION_ENCODINGS: readonly CompressionEncodingSpec[] = [
  { token: 'gzip', levelField: 'compression_gzip_level', minLevel: 1, maxLevel: 9 },
  { token: 'br', levelField: 'compression_brotli_level', minLevel: 1, maxLevel: 11 },
  { token: 'zstd', levelField: 'compression_zstd_level', minLevel: 1, maxLevel: 19 },
];

/** The level of every encoding of a route that sets none. */
export const DEFAULT_COMPRESSION_LEVEL = 6;
