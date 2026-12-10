import type {
  ArchitectureMode,
  BinaryFormat,
  BinaryMetadataSnapshot,
  BookmarkRecord,
  BreakpointRecord,
  BytePatchRecord,
  SavedWorkspaceSummary,
  SignatureMatch,
} from '../types';

export const STATIC_DISCOVERY_CACHE_SCHEMA_VERSION = 2;

export interface PersistedWorkspaceState {
  sha256: string;
  fileName: string;
  fileSize: number;
  format: BinaryFormat;
  arch: ArchitectureMode;
  updatedAt: number;
  selectedVa: number;
  functionRenames: Record<string, string>;
  comments: Record<string, string>;
  bookmarks: BookmarkRecord[];
  patches: BytePatchRecord[];
  breakpoints: BreakpointRecord[];
  discoveredSignatures?: SignatureMatch[];
  functionCount: number;
  stringCount: number;
  isUnpackedCreation?: boolean;
  parentSha256?: string;
  parentFileName?: string;
  linkedUnpackedSha256?: string;
  linkedUnpackedFileName?: string;
}

export interface PersistedStaticDiscoveryCache {
  schemaVersion: number;
  sha256: string;
  fileSize: number;
  fnv1a64: string;
  fileName: string;
  savedAt: number;
  meta: BinaryMetadataSnapshot;
  discoveredSignatures: SignatureMatch[];
}

const INDEX_STORAGE_KEY = 'disasmstudio.workspaces.index.v1';
const STATE_KEY_PREFIX = 'disasmstudio.workspace.state.v1.';
const DISCOVERY_KEY_PREFIX = 'disasmstudio.discovery.cache.v2.';
const ACTIVE_KEY = 'disasmstudio.workspaces.active.v1';
const IDB_NAME = 'DisasmStudioWorkspaceStore';
const IDB_STORE = 'binaryBytes';
const IDB_DISCOVERY_STORE = 'staticDiscoveryCache';
const IDB_VERSION = 2;
const MAX_STORED_WORKSPACES = 16;
const MAX_LOCALSTORAGE_DISCOVERY_BYTES = 1_500_000;

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function getDefaultStorage(): StorageLike | null {
  try {
    if (typeof globalThis !== 'undefined' && 'localStorage' in globalThis && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    // Ignore restricted storage access
  }
  return null;
}

export function discoveryFingerprintKey(fnv1a64: string, fileSize: number): string {
  return `${fnv1a64}_${fileSize}`;
}

function openBytesDb(): Promise<IDBDatabase | null> {
  return new Promise((resolve) => {
    try {
      if (typeof indexedDB === 'undefined') {
        resolve(null);
        return;
      }
      const req = indexedDB.open(IDB_NAME, IDB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
        if (!db.objectStoreNames.contains(IDB_DISCOVERY_STORE)) {
          db.createObjectStore(IDB_DISCOVERY_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

export async function saveBinaryBytesToIndexedDb(sha256: string, bytes: Uint8Array): Promise<boolean> {
  if (!sha256 || bytes.length === 0 || bytes.length > 32 * 1024 * 1024) return false;
  const db = await openBytesDb();
  if (!db) return false;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(new Uint8Array(bytes), sha256);
      tx.oncomplete = () => {
        db.close();
        resolve(true);
      };
      tx.onerror = () => {
        db.close();
        resolve(false);
      };
    } catch {
      db.close();
      resolve(false);
    }
  });
}

export async function loadBinaryBytesFromIndexedDb(sha256: string): Promise<Uint8Array | null> {
  if (!sha256) return null;
  const db = await openBytesDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(sha256);
      req.onsuccess = () => {
        const res = req.result;
        db.close();
        if (res instanceof Uint8Array) resolve(res);
        else if (res instanceof ArrayBuffer) resolve(new Uint8Array(res));
        else resolve(null);
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      db.close();
      resolve(null);
    }
  });
}

export function serializeStaticDiscoveryCache(
  meta: BinaryMetadataSnapshot,
  discoveredSignatures: SignatureMatch[] = []
): PersistedStaticDiscoveryCache {
  return {
    schemaVersion: STATIC_DISCOVERY_CACHE_SCHEMA_VERSION,
    sha256: meta.sha256,
    fileSize: meta.fileSize,
    fnv1a64: meta.fnv1a64,
    fileName: meta.fileName,
    savedAt: Date.now(),
    meta,
    discoveredSignatures: [...discoveredSignatures],
  };
}

export function validateStaticDiscoveryCache(
  candidate: unknown,
  expectedFnv1a64: string,
  expectedFileSize: number
): PersistedStaticDiscoveryCache | null {
  if (!candidate || typeof candidate !== 'object') return null;
  const entry = candidate as PersistedStaticDiscoveryCache;
  if (
    entry.schemaVersion !== STATIC_DISCOVERY_CACHE_SCHEMA_VERSION ||
    entry.fnv1a64 !== expectedFnv1a64 ||
    entry.fileSize !== expectedFileSize ||
    !entry.meta ||
    entry.meta.fnv1a64 !== expectedFnv1a64 ||
    entry.meta.fileSize !== expectedFileSize ||
    !Array.isArray(entry.meta.functions) ||
    !Array.isArray(entry.meta.sections)
  ) {
    return null;
  }
  return {
    ...entry,
    discoveredSignatures: Array.isArray(entry.discoveredSignatures)
      ? entry.discoveredSignatures
      : [],
  };
}

export function saveStaticDiscoveryCacheToStorage(
  entry: PersistedStaticDiscoveryCache,
  storage: StorageLike | null = getDefaultStorage()
): boolean {
  if (!storage || !entry.fnv1a64 || entry.fileSize <= 0) return false;
  try {
    const serialized = JSON.stringify(entry);
    if (serialized.length > MAX_LOCALSTORAGE_DISCOVERY_BYTES) return false;
    storage.setItem(
      DISCOVERY_KEY_PREFIX + discoveryFingerprintKey(entry.fnv1a64, entry.fileSize),
      serialized
    );
    return true;
  } catch {
    return false;
  }
}

export function loadStaticDiscoveryCacheFromStorage(
  fnv1a64: string,
  fileSize: number,
  storage: StorageLike | null = getDefaultStorage()
): PersistedStaticDiscoveryCache | null {
  if (!storage || !fnv1a64 || fileSize <= 0) return null;
  try {
    const raw = storage.getItem(DISCOVERY_KEY_PREFIX + discoveryFingerprintKey(fnv1a64, fileSize));
    if (!raw) return null;
    return validateStaticDiscoveryCache(JSON.parse(raw), fnv1a64, fileSize);
  } catch {
    return null;
  }
}

export async function saveStaticDiscoveryCache(
  meta: BinaryMetadataSnapshot,
  discoveredSignatures: SignatureMatch[] = [],
  storage: StorageLike | null = getDefaultStorage()
): Promise<boolean> {
  if (!meta.fnv1a64 || meta.fileSize <= 0) return false;
  const entry = serializeStaticDiscoveryCache(meta, discoveredSignatures);
  const fpKey = discoveryFingerprintKey(meta.fnv1a64, meta.fileSize);
  const storedLocal = saveStaticDiscoveryCacheToStorage(entry, storage);
  const db = await openBytesDb();
  if (!db) return storedLocal;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_DISCOVERY_STORE, 'readwrite');
      tx.objectStore(IDB_DISCOVERY_STORE).put(entry, fpKey);
      tx.oncomplete = () => {
        db.close();
        resolve(true);
      };
      tx.onerror = () => {
        db.close();
        resolve(storedLocal);
      };
    } catch {
      db.close();
      resolve(storedLocal);
    }
  });
}

export async function loadStaticDiscoveryCache(
  fnv1a64: string,
  fileSize: number,
  storage: StorageLike | null = getDefaultStorage()
): Promise<PersistedStaticDiscoveryCache | null> {
  if (!fnv1a64 || fileSize <= 0) return null;
  const fastLocal = loadStaticDiscoveryCacheFromStorage(fnv1a64, fileSize, storage);
  if (fastLocal) return fastLocal;
  const db = await openBytesDb();
  if (!db) return null;
  const fpKey = discoveryFingerprintKey(fnv1a64, fileSize);
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_DISCOVERY_STORE, 'readonly');
      const req = tx.objectStore(IDB_DISCOVERY_STORE).get(fpKey);
      req.onsuccess = () => {
        const res = req.result;
        db.close();
        resolve(validateStaticDiscoveryCache(res, fnv1a64, fileSize));
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      db.close();
      resolve(null);
    }
  });
}

export function listSavedWorkspaces(storage: StorageLike | null = getDefaultStorage()): SavedWorkspaceSummary[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(INDEX_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return (parsed as SavedWorkspaceSummary[])
      .filter((item) => item && typeof item.sha256 === 'string' && typeof item.fileName === 'string')
      .sort((a, b) => (b.updatedAt ?? 0) - (a.updatedAt ?? 0));
  } catch {
    return [];
  }
}

export function loadSavedWorkspaceState(
  sha256: string,
  storage: StorageLike | null = getDefaultStorage()
): PersistedWorkspaceState | null {
  if (!storage || !sha256) return null;
  try {
    const raw = storage.getItem(STATE_KEY_PREFIX + sha256);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as PersistedWorkspaceState;
    if (!parsed || parsed.sha256 !== sha256) return null;
    return {
      ...parsed,
      functionRenames: parsed.functionRenames ?? {},
      comments: parsed.comments ?? {},
      bookmarks: Array.isArray(parsed.bookmarks) ? parsed.bookmarks : [],
      patches: Array.isArray(parsed.patches) ? parsed.patches : [],
      breakpoints: Array.isArray(parsed.breakpoints) ? parsed.breakpoints : [],
      discoveredSignatures: Array.isArray(parsed.discoveredSignatures)
        ? parsed.discoveredSignatures
        : [],
    };
  } catch {
    return null;
  }
}

export function saveWorkspaceState(
  state: PersistedWorkspaceState,
  storage: StorageLike | null = getDefaultStorage()
): SavedWorkspaceSummary[] {
  if (!storage || !state.sha256) return listSavedWorkspaces(storage);
  try {
    storage.setItem(STATE_KEY_PREFIX + state.sha256, JSON.stringify(state));
    const existing = listSavedWorkspaces(storage).filter((s) => s.sha256 !== state.sha256);
    const summary: SavedWorkspaceSummary = {
      sha256: state.sha256,
      fileName: state.fileName,
      fileSize: state.fileSize,
      format: state.format,
      arch: state.arch,
      updatedAt: state.updatedAt,
      patchCount: state.patches.length,
      bookmarkCount: state.bookmarks.length,
      renameCount: Object.keys(state.functionRenames).length,
      functionCount: state.functionCount,
      stringCount: state.stringCount,
      isUnpackedCreation: state.isUnpackedCreation,
      parentSha256: state.parentSha256,
      parentFileName: state.parentFileName,
      linkedUnpackedSha256: state.linkedUnpackedSha256,
      linkedUnpackedFileName: state.linkedUnpackedFileName,
    };
    const next = [summary, ...existing].slice(0, MAX_STORED_WORKSPACES);
    const kept = new Set(next.map((s) => s.sha256));
    for (const old of existing) {
      if (!kept.has(old.sha256)) {
        storage.removeItem(STATE_KEY_PREFIX + old.sha256);
      }
    }
    storage.setItem(INDEX_STORAGE_KEY, JSON.stringify(next));
    return next;
  } catch {
    return listSavedWorkspaces(storage);
  }
}

export function linkParentToUnpackedWorkspace(
  parentSha256: string,
  unpackedSha256: string,
  unpackedFileName: string,
  storage: StorageLike | null = getDefaultStorage()
): void {
  if (!storage || !parentSha256 || !unpackedSha256) return;
  const parent = loadSavedWorkspaceState(parentSha256, storage);
  if (parent) {
    parent.linkedUnpackedSha256 = unpackedSha256;
    parent.linkedUnpackedFileName = unpackedFileName;
    parent.updatedAt = Date.now();
    saveWorkspaceState(parent, storage);
  }
}

export function getLastActiveWorkspaceSha(
  storage: StorageLike | null = getDefaultStorage()
): string | null {
  if (!storage) return null;
  try {
    return storage.getItem(ACTIVE_KEY);
  } catch {
    return null;
  }
}

export function setLastActiveWorkspaceSha(
  sha256: string,
  storage: StorageLike | null = getDefaultStorage()
): void {
  if (!storage || !sha256) return;
  try {
    storage.setItem(ACTIVE_KEY, sha256);
  } catch {
    // Ignore storage quota errors
  }
}

export function deleteSavedWorkspace(
  sha256: string,
  storage: StorageLike | null = getDefaultStorage()
): SavedWorkspaceSummary[] {
  if (!storage || !sha256) return listSavedWorkspaces(storage);
  try {
    storage.removeItem(STATE_KEY_PREFIX + sha256);
    const next = listSavedWorkspaces(storage).filter((s) => s.sha256 !== sha256);
    storage.setItem(INDEX_STORAGE_KEY, JSON.stringify(next));
    if (storage.getItem(ACTIVE_KEY) === sha256) {
      storage.removeItem(ACTIVE_KEY);
    }
    return next;
  } catch {
    return listSavedWorkspaces(storage);
  }
}
