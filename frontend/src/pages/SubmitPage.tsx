import React, { useRef, useState } from 'react';
import axios from 'axios';
import { useNavigate } from 'react-router-dom';
import { Box, Button, CircularProgress, Collapse, LinearProgress, TextField, Typography } from '@mui/material';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import CloudUploadOutlinedIcon from '@mui/icons-material/CloudUploadOutlined';
import EmailOutlinedIcon from '@mui/icons-material/EmailOutlined';
import SecurityRoundedIcon from '@mui/icons-material/SecurityRounded';
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded';
import { apiScanFile, type ScanModuleResult } from '../api/client';
import { DetectionDetails, ModuleEvidenceCard } from '../components/ScanResultCards';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { TOKENS } from '../theme';

function submissionError(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail || error.response?.data?.error;
    if (error.response?.status === 401) return 'Your session has expired. Please sign in again.';
    if (typeof detail === 'string') return detail;
    if (error.response?.status === 413) return 'File exceeds the 25 MB limit.';
    if (error.response?.status && error.response.status >= 500) {
      return 'The server could not process this submission. Please try again.';
    }
    if (error.code === 'ECONNABORTED') return 'The analysis timed out. Check the server and try again.';
    if (!error.response) return 'Cannot reach the server. Check that the website and backend are running.';
  }
  return 'Submission failed. Check the server connection and try again.';
}

export const SubmitPage: React.FC = () => {
  const { config, createArtifactSubmission, refreshSubmissions } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileContext, setFileContext] = useState('');
  const [showTransferMeta, setShowTransferMeta] = useState(false);
  const [pageUrl, setPageUrl] = useState('');
  const [destination, setDestination] = useState('');
  const [scanningFile, setScanningFile] = useState(false);
  const [uploadingFile, setUploadingFile] = useState(false);
  const [scanResult, setScanResult] = useState<ScanModuleResult | null>(null);

  const artifactFileInputRef = useRef<HTMLInputElement>(null);

  const handleSelectFile = (candidate?: File | null) => {
    if (!candidate) return;
    if (candidate.size > 25 * 1024 * 1024) {
      showToast('File exceeds the 25 MB limit', 'error');
      return;
    }
    setSelectedFile(candidate);
    setScanResult(null);
  };

  const handleClear = () => {
    setSelectedFile(null);
    setFileContext('');
    setPageUrl('');
    setDestination('');
    setScanResult(null);
    if (artifactFileInputRef.current) {
      artifactFileInputRef.current.value = '';
    }
  };

  const handleScanFile = async () => {
    if (!selectedFile) return;
    setScanningFile(true);
    try {
      const data = await apiScanFile({
        file: selectedFile,
        pageUrl: pageUrl.trim(),
        destination: destination.trim(),
        direction: 'upload',
        context: fileContext,
      });
      setScanResult(data);
      void refreshSubmissions();
      showToast(
        `${selectedFile.name}: ${data.prediction} (Risk ${data.risk_score}%)`,
        data.prediction === 'Dangerous' ? 'error' : 'success'
      );
    } catch (error) {
      showToast(submissionError(error), 'error');
    } finally {
      setScanningFile(false);
    }
  };

  const handleUploadArtifact = async () => {
    if (!selectedFile) return;
    if (selectedFile.size > 25 * 1024 * 1024) {
      showToast('File exceeds the 25 MB limit', 'error');
      return;
    }
    setUploadingFile(true);
    try {
      const lower = selectedFile.name.toLowerCase();
      const kind = lower.endsWith('.eml') || lower.endsWith('.msg') ? 'MAIL' : 'FILE';
      const created = await createArtifactSubmission(kind, selectedFile.name, fileContext, selectedFile);
      showToast(`Submitted: ${selectedFile.name}, case #${created.id}`);
      navigate('/submissions', { state: { openCaseId: created.id } });
    } catch (error) {
      showToast(submissionError(error), 'error');
    } finally {
      setUploadingFile(false);
    }
  };

  const handleCopyReportAddress = () => {
    navigator.clipboard?.writeText(config.report_address);
    showToast(`Copied ${config.report_address}`);
  };

  return (
    <Box sx={{ display: 'grid', gap: 2.5 }}>
      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: '1.85fr 1fr' },
          gap: 2.5,
          alignItems: 'stretch',
        }}
      >
        {/* Left Column: Email & File Upload Card */}
        <Box
          className="glass-card"
          sx={{ p: 3, display: 'flex', flexDirection: 'column', minWidth: 0 }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
            <EmailOutlinedIcon sx={{ fontSize: 19, color: TOKENS.primary }} />
            <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
              Suspicious email or file
            </Typography>
          </Box>
          <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, mb: 2 }}>
            {config.virustotal_configured
              ? 'Scan an .eml email or file for magic-byte spoofing, extension mismatches, encryption, YARA signatures, transfer risks, and VirusTotal reputation.'
              : 'Scan an .eml email or file for magic-byte spoofing, extension mismatches, encryption, YARA signatures, and transfer security checks.'}
          </Typography>

          <input
            ref={artifactFileInputRef}
            type="file"
            hidden
            onChange={(e) => {
              handleSelectFile(e.target.files?.[0]);
            }}
          />

          <Box
            onClick={() => artifactFileInputRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              handleSelectFile(e.dataTransfer.files?.[0]);
            }}
            sx={{
              border: `1.5px dashed ${TOKENS.cardBorderHover}`,
              borderRadius: '12px',
              p: 3,
              textAlign: 'center',
              backgroundColor: TOKENS.cardSubtle,
              cursor: 'pointer',
              mb: selectedFile ? 2 : 0,
              flex: selectedFile ? '0 0 auto' : 1,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              '&:hover': { borderColor: TOKENS.primary, backgroundColor: TOKENS.primarySoftBg },
            }}
          >
            <CloudUploadOutlinedIcon sx={{ fontSize: 28, color: TOKENS.primary, mb: 0.5 }} />
            <Typography sx={{ fontSize: '13.5px', fontWeight: 600, color: TOKENS.textPrimary }}>
              {selectedFile
                ? selectedFile.name
                : 'Click to browse or drag & drop a file or email (.eml)'}
            </Typography>
            <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mt: 0.25 }}>
              {selectedFile
                ? `${Math.max(1, Math.round(selectedFile.size / 1024))} KB ready for security scan`
                : 'Maximum 25 MB · Original filename is preserved'}
            </Typography>
          </Box>

          {selectedFile && (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
              <TextField
                label="Context (optional)"
                multiline
                minRows={2}
                fullWidth
                value={fileContext}
                onChange={(e) => setFileContext(e.target.value)}
              />

              <Box>
                <Button
                  size="small"
                  variant="text"
                  onClick={() => setShowTransferMeta((v) => !v)}
                  endIcon={
                    <ExpandMoreRoundedIcon
                      sx={{
                        transform: showTransferMeta ? 'rotate(180deg)' : 'rotate(0deg)',
                        transition: 'transform 160ms ease',
                      }}
                    />
                  }
                  sx={{ px: 0.5, fontSize: '12.5px', color: TOKENS.textMuted }}
                >
                  Transfer context (page URL &amp; destination)
                </Button>
                <Collapse in={showTransferMeta}>
                  <Box
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                      gap: 1.5,
                      pt: 1,
                    }}
                  >
                    <TextField
                      size="small"
                      fullWidth
                      label="Source Page URL (optional)"
                      placeholder="https://portal.example.com/upload"
                      value={pageUrl}
                      onChange={(e) => setPageUrl(e.target.value)}
                    />
                    <TextField
                      size="small"
                      fullWidth
                      label="Transfer Destination URL (optional)"
                      placeholder="https://storage.example.com/files"
                      value={destination}
                      onChange={(e) => setDestination(e.target.value)}
                    />
                  </Box>
                </Collapse>
              </Box>

              {scanningFile && <LinearProgress />}

              <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1, flexWrap: 'wrap' }}>
                <Button
                  variant="outlined"
                  onClick={handleClear}
                  disabled={scanningFile || uploadingFile}
                >
                  Clear
                </Button>
                <Button
                  variant="outlined"
                  disabled={scanningFile || uploadingFile}
                  onClick={handleUploadArtifact}
                >
                  {uploadingFile ? 'Submitting...' : 'Open in Cases'}
                </Button>
                <Button
                  variant="contained"
                  disabled={scanningFile || uploadingFile}
                  startIcon={
                    scanningFile ? (
                      <CircularProgress size={16} color="inherit" />
                    ) : (
                      <SecurityRoundedIcon fontSize="small" />
                    )
                  }
                  onClick={handleScanFile}
                >
                  {scanningFile ? 'Scanning...' : 'Scan file'}
                </Button>
              </Box>
            </Box>
          )}
        </Box>

        {/* Right Column */}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
          {/* What to submit card */}
          <Box className="glass-card" sx={{ p: 2.75 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5 }}>
              <InfoOutlinedIcon sx={{ fontSize: 19, color: TOKENS.textMuted }} />
              <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>
                What to submit
              </Typography>
            </Box>

            <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, lineHeight: 1.55, mb: 2 }}>
              Keep context brief and factual. Prefer original artifacts. Do not alter submitted
              content unless required by policy.
            </Typography>

            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25, mb: 2.25 }}>
              {[
                {
                  icon: <DescriptionOutlinedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />,
                  text: 'Files and attachments',
                },
                {
                  icon: <EmailOutlinedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />,
                  text: 'Exported emails (.eml)',
                },
              ].map((row) => (
                <Box key={row.text} sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                  {row.icon}
                  <Typography sx={{ fontSize: '13px', color: TOKENS.textPrimary }}>
                    {row.text}
                  </Typography>
                </Box>
              ))}
            </Box>

            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                File: magic-byte, mismatch, double-extension &amp; encryption check
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                Email: export as .eml for header, link &amp; attachment inspection
              </Typography>
            </Box>
          </Box>

          {/* Forward suspicious email card */}
          <Box className="glass-card" sx={{ p: 2.75 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.25 }}>
              <ContentCopyRoundedIcon sx={{ fontSize: 18, color: TOKENS.textMuted }} />
              <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>
                Forward suspicious email
              </Typography>
            </Box>

            <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, lineHeight: 1.5, mb: 2 }}>
              Alternative intake channel. Click to copy the reporting address.
            </Typography>

            <Button
              variant="outlined"
              fullWidth
              startIcon={<ContentCopyRoundedIcon sx={{ fontSize: 17 }} />}
              onClick={handleCopyReportAddress}
              sx={{
                py: 1,
                borderRadius: '10px',
                borderColor: TOKENS.primaryBorder,
                color: TOKENS.primaryLink,
                fontWeight: 600,
                fontSize: '13.5px',
                '&:hover': {
                  backgroundColor: TOKENS.primarySoftBg,
                  borderColor: TOKENS.primary,
                },
              }}
            >
              {config.report_address}
            </Button>
          </Box>
        </Box>
      </Box>

      <DetectionDetails
        result={scanResult}
        onOpenCase={(id) => navigate('/submissions', { state: { openCaseId: id } })}
      />
      <ModuleEvidenceCard result={scanResult} />
    </Box>
  );
};
