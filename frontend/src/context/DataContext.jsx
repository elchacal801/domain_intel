import { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';

const DataContext = createContext(null);

function shardKey(domain) {
  if (!domain) return 'misc';
  const first = domain[0].toLowerCase();
  if (/[a-z]/.test(first)) return first;
  if (/[0-9]/.test(first)) return first;
  return 'misc';
}

export function DataProvider({ children }) {
  const [stats, setStats] = useState(null);
  const [fpMatches, setFpMatches] = useState(null);
  const [clusters, setClusters] = useState(null);
  const [shardManifest, setShardManifest] = useState(null);
  const [infraIndex, setInfraIndex] = useState(null);
  const [history, setHistory] = useState([]);
  const [loadErrors, setLoadErrors] = useState([]);
  const [loading, setLoading] = useState(true);

  const shardCacheRef = useRef(new Map());

  useEffect(() => {
    async function loadInitialData() {
      // A missing file must not look like an empty result, and one failure
      // must not discard the files that did load.
      const failed = [];
      const load = async (name, path) => {
        try {
          const res = await fetch(path);
          if (res.ok) return await res.json();
        } catch (err) {
          console.error(`Failed to load ${path}:`, err);
        }
        failed.push(name);
        return null;
      };
      try {
        const [statsRes, fpRes, clustersRes, manifestRes, infraRes, histRes] = await Promise.all([
          load('stats', './data/stats.json'),
          load('matches', './data/fingerprint_matches.json'),
          load('clusters', './data/clusters.json'),
          load('domains', './data/domain_shards.json'),
          load('infrastructure', './data/infra_index.json'),
          load('history', './history.json'),
        ]);
        setLoadErrors(failed);
        setStats(statsRes);
        setFpMatches(fpRes || []);
        setClusters(clustersRes || { nodes: [], edges: [] });
        setShardManifest(manifestRes || {});
        setInfraIndex(infraRes || { asn: {}, mx: {}, registrar: {}, fp: {}, a_record: {} });
        setHistory(histRes || []);
      } catch (err) {
        console.error('Failed to load data:', err);
      } finally {
        setLoading(false);
      }
    }
    loadInitialData();
  }, []);

  /** Load a single domain's data by fetching its shard. */
  const loadDomain = useCallback(async (domain) => {
    if (!domain) return null;
    const key = shardKey(domain);
    const cache = shardCacheRef.current;
    if (cache.has(key)) return cache.get(key)[domain] || null;
    try {
      const res = await fetch(`./data/domains_${key}.json`);
      if (!res.ok) { cache.set(key, {}); return null; }
      const data = await res.json();
      cache.set(key, data);
      return data[domain] || null;
    } catch { cache.set(key, {}); return null; }
  }, []);

  /** Load an entire shard (for browse mode). Returns {domain: data} dict. */
  const loadShard = useCallback(async (key) => {
    if (!key) return {};
    const cache = shardCacheRef.current;
    if (cache.has(key)) return cache.get(key);
    try {
      const res = await fetch(`./data/domains_${key}.json`);
      if (!res.ok) { cache.set(key, {}); return {}; }
      const data = await res.json();
      cache.set(key, data);
      return data;
    } catch { cache.set(key, {}); return {}; }
  }, []);

  return (
    <DataContext.Provider value={{ stats, fpMatches, clusters, shardManifest, infraIndex, history, loadErrors, loadDomain, loadShard, loading }}>
      {children}
    </DataContext.Provider>
  );
}

export function useData() {
  const ctx = useContext(DataContext);
  if (!ctx) throw new Error('useData must be used within DataProvider');
  return ctx;
}
