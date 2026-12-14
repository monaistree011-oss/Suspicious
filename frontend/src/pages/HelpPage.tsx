import React from 'react';
import { Box, Button, Typography } from '@mui/material';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { TOKENS } from '../theme';

const FAQS = [
  {
    q: 'What happens after I submit an email, URL, or file?',
    a: 'Suspicious checks available reputation information, email headers, text patterns, and local YARA rules. The current YARA ruleset contains an antivirus test signature; dynamic sandbox analysis is not configured. Results may be inconclusive.',
  },
  {
    q: 'Can I paste defanged indicators like hxxps:// or [.]?',
    a: 'Yes. The Submit page automatically refangs hxxp(s)://, [.], and (.), skips private or internal IP addresses, and unwraps Microsoft SafeLinks and Proofpoint URLDefense links.',
  },
  {
    q: 'What is the difference between SUSPICIOUS and DANGEROUS?',
    a: 'DANGEROUS indicates confirmed malicious infrastructure, phishing lures, or known bad hashes. SUSPICIOUS flags anomalous traits that warrant caution or CERT analyst review.',
  },
];

export const HelpPage: React.FC = () => {
  const { config } = useAuth();
  const { showToast } = useToast();

  return (
    <Box sx={{ maxWidth: 760 }}>
      <Typography variant="h4" sx={{ mb: 0.4 }}>
        Help
      </Typography>
      <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 3 }}>
        Frequently asked questions and phishing reporting channels for {config.org_name}.
      </Typography>

      <Box className="glass-card" sx={{ p: 3, mb: 2.5 }}>
        <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.5 }}>
          Forward suspicious emails
        </Typography>
        <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, mb: 2 }}>
          If you receive a questionable email in your inbox, forward it as an attachment to the
          reporting address below:
        </Typography>
        <Button
          variant="outlined"
          startIcon={<ContentCopyRoundedIcon sx={{ fontSize: 16 }} />}
          onClick={() => {
            navigator.clipboard?.writeText(config.report_address);
            showToast(`Copied ${config.report_address}`);
          }}
          sx={{ color: TOKENS.primaryLink, borderColor: TOKENS.primaryBorder }}
        >
          {config.report_address}
        </Button>
      </Box>

      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        {FAQS.map((item) => (
          <Box key={item.q} className="glass-card" sx={{ p: 2.75 }}>
            <Typography sx={{ fontSize: '15px', fontWeight: 700, mb: 0.75 }}>{item.q}</Typography>
            <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, lineHeight: 1.55 }}>
              {item.a}
            </Typography>
          </Box>
        ))}
      </Box>
    </Box>
  );
};
