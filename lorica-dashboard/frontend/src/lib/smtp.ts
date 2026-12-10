/** The transport security of an email notification channel, as `SmtpEncryption` serialises it. */
export type SmtpEncryption = 'starttls' | 'tls' | 'none';

/**
 * The port the notifier dials when a channel's config carries no
 * `smtp_port`: `default_port_for` in `lorica-notify/src/channels/email.rs`,
 * which `smtp.test.ts` holds this table to. The form sends a port only
 * when the operator types one, so these are what an empty field means.
 */
export const SMTP_DEFAULT_PORT: Readonly<Record<SmtpEncryption, number>> = {
  starttls: 587,
  tls: 465,
  none: 25,
};
