# Security Policy

MailSentinel treats DMARC reports as sensitive operational input. It reads locally, caps input at 10 MiB, uses the standard library XML decoder, never resolves DNS, never connects to IMAP, and never sends report contents to a service.

Source IPs and domains appear in findings because they are investigation evidence. Review reports before sharing them publicly. The tool is not a complete email-security assessment or legal advice.

Report vulnerabilities privately through GitHub Security Advisories. Do not include private reports or credentials in public issues.
