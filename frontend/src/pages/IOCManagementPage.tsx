import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Alert, Box, Button, Tab, Tabs, Typography } from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import { IOCChecker } from '../components/ioc/IOCChecker';
import { IOCBulkChecker } from '../components/ioc/IOCBulkChecker';
import { IOCSearch } from '../components/ioc/IOCSearch';
import { IOCReporter } from '../components/ioc/IOCReporter';
import { getIOCStats, type IOCStats, type IOCType } from '../api/ioc';
import { TOKENS } from '../theme';

type TabValue = 'check' | 'bulk' | 'search' | 'report';

const VALID_TYPES = new Set<IOCType>([
  'url',
  'domain',
  'ip',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
  'filename',
  'email',
]);

export const IOCManagementPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [activeTab, setActiveTab] = useState<TabValue>('check');
  const [refreshKey, setRefreshKey] = useState(0);
  const [stats, setStats] = useState<IOCStats | null>(null);
  const [statsError, setStatsError] = useState('');

  useEffect(() => {
    let current = true;
    setStatsError('');
    getIOCStats().then(data => {
      if (current) setStats(data);
    }).catch(err => {
      if (current) {
        setStats(null);
        setStatsError(err instanceof Error ? err.message : 'Unable to load IOC statistics');
      }
    });
    return () => { current = false; };
  }, [refreshKey]);
  const [inspectedIOC, setInspectedIOC] = useState<{
    type: IOCType;
    value: string;
  } | null>(null);

  const rawTypeParam = searchParams.get('type') as IOCType | null;
  const rawType = rawTypeParam && VALID_TYPES.has(rawTypeParam) ? rawTypeParam : undefined;
  const rawValue = searchParams.get('value') || undefined;

  useEffect(() => {
    setInspectedIOC(null);
    const tab = searchParams.get('tab');
    if (tab === 'check' || tab === 'bulk' || tab === 'search' || tab === 'report') {
      setActiveTab(tab);
    }
  }, [searchParams]);

  const handleDatabaseUpdated = () => setRefreshKey((k) => k + 1);

  const handleInspectIOC = (type: IOCType, value: string) => {
    setInspectedIOC({ type, value });
    setActiveTab('check');
  };

  return (
    <Box sx={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 2.5 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 1.5 }}>
        <StorageOutlinedIcon sx={{ fontSize: 32, color: TOKENS.primary }} />
        <Box sx={{ flex: '1 1 240px' }}>
          <Typography variant="h4">IOC Management</Typography>
          <Typography variant="body2" sx={{ color: TOKENS.textMuted, mt: 0.25 }}>
            Check indicators of compromise, review local matches and report threats.
          </Typography>
        </Box>
        <Button variant="outlined" size="small" startIcon={<RefreshRoundedIcon />} onClick={handleDatabaseUpdated}>
          Refresh
        </Button>
      </Box>

      {statsError && <Alert severity="warning">{statsError}</Alert>}
      {stats && (
        <Box className="glass-card" aria-label="Local IOC statistics" role="region"
          sx={{ display: 'grid', gridTemplateColumns: { xs: 'repeat(2, 1fr)', sm: 'repeat(4, 1fr)' }, gap: 2, p: 2.5 }}>
          {[
            ['Tracked indicators', stats.total, TOKENS.primary],
            ['Critical', stats.bySeverity.critical ?? 0, TOKENS.verdict.DANGEROUS.color],
            ['High severity', stats.bySeverity.high ?? 0, TOKENS.verdict.SUSPICIOUS.color],
            ['Blocked', stats.blocked ?? '—', TOKENS.textPrimary],
          ].map(([label, value, color]) => (
            <Box key={label} sx={{ borderLeft: `3px solid ${color}`, pl: 1.5 }}>
              <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>{label}</Typography>
              <Typography variant="h5" sx={{ fontWeight: 700 }}>{value}</Typography>
            </Box>
          ))}
        </Box>
      )}
      <Box>
        <Tabs
          value={activeTab}
          onChange={(_e, val) => setActiveTab(val as TabValue)}
          variant="scrollable"
          scrollButtons="auto"
          sx={{ mb: 2.5 }}
        >
          <Tab value="check" label="Check" />
          <Tab value="bulk" label="Bulk Check" />
          <Tab value="search" label="Search" />
          <Tab value="report" label="Report" />
        </Tabs>

        {activeTab === 'check' && (
          <IOCChecker
            initialType={inspectedIOC?.type || rawType}
            initialValue={inspectedIOC?.value || rawValue}
            onDatabaseUpdated={handleDatabaseUpdated}
          />
        )}

        {activeTab === 'bulk' && <IOCBulkChecker />}

        {activeTab === 'search' && (
          <IOCSearch
            refreshKey={refreshKey}
            onInspectIOC={handleInspectIOC}
            onDatabaseUpdated={handleDatabaseUpdated}
          />
        )}

        {activeTab === 'report' && (
          <IOCReporter onDatabaseUpdated={handleDatabaseUpdated} />
        )}
      </Box>
    </Box>
  );
};
