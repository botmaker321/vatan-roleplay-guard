const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const WHITELIST_MODULES = [
  'FULL',
  'CHANNEL_CREATE',
  'CHANNEL_DELETE',
  'CHANNEL_UPDATE',
  'ROLE_CREATE',
  'ROLE_DELETE',
  'ROLE_UPDATE',
  'ROLE_PERMISSION',
  'BAN',
  'KICK',
  'TIMEOUT',
  'PRUNE',
  'WEBHOOK',
  'BOT_ADD',
  'EMOJI_STICKER',
  'GUILD_UPDATE',
  'VANITY_UPDATE',
  'MEMBER_ROLE',
  'SPAM_RAID',
  'BACKUP_RESTORE',
];

const PUNISHMENT_TYPES = ['BAN', 'KICK', 'JAIL', 'REMOVE_ROLES', 'TIMEOUT', 'LOG_ONLY'];
const BLACKLIST_TYPES = ['USER', 'BOT', 'WORD', 'DOMAIN', 'INVITE'];
const SEVERITY_TYPES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

const DEFAULT_MODULES = {
  CHANNEL_CREATE: { enabled: true, punishment: 'BAN' },
  CHANNEL_DELETE: { enabled: true, punishment: 'BAN' },
  CHANNEL_UPDATE: { enabled: true, punishment: 'REMOVE_ROLES' },
  ROLE_CREATE: { enabled: true, punishment: 'BAN' },
  ROLE_DELETE: { enabled: true, punishment: 'BAN' },
  ROLE_UPDATE: { enabled: true, punishment: 'REMOVE_ROLES' },
  ROLE_PERMISSION: { enabled: true, punishment: 'BAN' },
  BAN: { enabled: true, punishment: 'BAN' },
  KICK: { enabled: true, punishment: 'REMOVE_ROLES' },
  TIMEOUT: { enabled: true, punishment: 'REMOVE_ROLES' },
  PRUNE: { enabled: true, punishment: 'BAN' },
  WEBHOOK: { enabled: true, punishment: 'BAN' },
  BOT_ADD: { enabled: true, punishment: 'BAN' },
  EMOJI_STICKER: { enabled: true, punishment: 'REMOVE_ROLES' },
  GUILD_UPDATE: { enabled: true, punishment: 'BAN' },
  VANITY_UPDATE: { enabled: true, punishment: 'BAN' },
  MEMBER_ROLE: { enabled: true, punishment: 'REMOVE_ROLES' },
  SPAM_RAID: { enabled: true, punishment: 'TIMEOUT' },
  ALT_ACCOUNT: { enabled: true, punishment: 'JAIL' },
  SELF_GUARD: { enabled: true, punishment: 'BAN' },
};

const GUARD_MODULE_NAMES = Object.keys(DEFAULT_MODULES);

class GuardDatabase {
  constructor(dbPath) {
    const resolved = path.resolve(dbPath || process.env.DB_PATH || path.join(__dirname, 'data', 'vatan_guard.sqlite'));
    const dir = path.dirname(resolved);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    this.dbPath = resolved;
    this.db = new Database(resolved);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this.db.pragma('busy_timeout = 5000');
    this._initSchema();
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS settings (
        guild_id TEXT PRIMARY KEY,
        category_id TEXT,
        guard_log_id TEXT,
        guard_kritik_id TEXT,
        whitelist_log_id TEXT,
        blacklist_log_id TEXT,
        backup_log_id TEXT,
        raid_log_id TEXT,
        jail_role_id TEXT,
        modules_json TEXT NOT NULL,
        alt_account_days INTEGER NOT NULL DEFAULT 7,
        alt_account_action TEXT NOT NULL DEFAULT 'JAIL',
        raid_threshold INTEGER NOT NULL DEFAULT 8,
        raid_window_sec INTEGER NOT NULL DEFAULT 10,
        spam_threshold INTEGER NOT NULL DEFAULT 6,
        spam_window_sec INTEGER NOT NULL DEFAULT 5,
        mention_threshold INTEGER NOT NULL DEFAULT 5,
        auto_unban INTEGER NOT NULL DEFAULT 1,
        panic_active INTEGER NOT NULL DEFAULT 0,
        panic_snapshot_json TEXT,
        dry_run INTEGER NOT NULL DEFAULT 0,
        vanity_url TEXT,
        backup_interval_min INTEGER NOT NULL DEFAULT 60,
        honeypot_channel_id TEXT,
        honeypot_action TEXT NOT NULL DEFAULT 'BAN',
        antinuke_threshold INTEGER NOT NULL DEFAULT 4,
        antinuke_window_sec INTEGER NOT NULL DEFAULT 15,
        ghost_ping_guard INTEGER NOT NULL DEFAULT 1,
        invite_tracker INTEGER NOT NULL DEFAULT 1,
        link_flood_limit INTEGER NOT NULL DEFAULT 3,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS whitelist (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK(target_type IN ('user', 'role')),
        module TEXT NOT NULL,
        quota_limit INTEGER,
        quota_window_sec INTEGER,
        expires_at INTEGER,
        added_by TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        UNIQUE(guild_id, target_id, module)
      );

      CREATE TABLE IF NOT EXISTS whitelist_usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        module TEXT NOT NULL,
        timestamp INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blacklist (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        type TEXT NOT NULL CHECK(type IN ('USER', 'BOT', 'WORD', 'DOMAIN', 'INVITE')),
        reason TEXT NOT NULL,
        evidence TEXT,
        severity TEXT NOT NULL DEFAULT 'HIGH' CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        expires_at INTEGER,
        added_by TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS jails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        saved_roles_json TEXT NOT NULL,
        reason TEXT NOT NULL,
        expires_at INTEGER,
        created_at INTEGER NOT NULL,
        UNIQUE(guild_id, user_id)
      );

      CREATE TABLE IF NOT EXISTS backups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL CHECK(type IN ('AUTO', 'MANUAL', 'DELTA')),
        pinned INTEGER NOT NULL DEFAULT 0,
        guild_data_json TEXT NOT NULL,
        channels_json TEXT NOT NULL,
        roles_json TEXT NOT NULL,
        member_roles_json TEXT NOT NULL,
        emojis_json TEXT NOT NULL,
        file_path TEXT,
        checksum TEXT,
        encrypted INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS risk_scores (
        guild_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        score INTEGER NOT NULL DEFAULT 0,
        strikes INTEGER NOT NULL DEFAULT 0,
        last_reason TEXT,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY(guild_id, user_id)
      );

      CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        category TEXT NOT NULL,
        points INTEGER NOT NULL DEFAULT 0,
        details TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS appeals_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        note TEXT NOT NULL,
        author_id TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS incident_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id TEXT NOT NULL,
        module TEXT NOT NULL,
        executor_id TEXT,
        target_id TEXT,
        action_taken TEXT NOT NULL,
        details TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_wl_usage_lookup ON whitelist_usage(guild_id, target_id, module, timestamp);
      CREATE INDEX IF NOT EXISTS idx_wl_lookup ON whitelist(guild_id, target_id);
      CREATE INDEX IF NOT EXISTS idx_bl_lookup ON blacklist(guild_id, type, target_id);
      CREATE INDEX IF NOT EXISTS idx_backups_lookup ON backups(guild_id, type, created_at);
      CREATE INDEX IF NOT EXISTS idx_incidents_lookup ON incident_logs(guild_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_sec_events_lookup ON security_events(guild_id, user_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_risk_scores_lookup ON risk_scores(guild_id, score);
      CREATE INDEX IF NOT EXISTS idx_notes_lookup ON appeals_notes(guild_id, user_id);
    `);
    this._ensureColumns('settings', {
      honeypot_channel_id: 'TEXT',
      honeypot_action: "TEXT NOT NULL DEFAULT 'BAN'",
      antinuke_threshold: 'INTEGER NOT NULL DEFAULT 4',
      antinuke_window_sec: 'INTEGER NOT NULL DEFAULT 15',
      ghost_ping_guard: 'INTEGER NOT NULL DEFAULT 1',
      invite_tracker: 'INTEGER NOT NULL DEFAULT 1',
      link_flood_limit: 'INTEGER NOT NULL DEFAULT 3',
    });
    this._ensureColumns('backups', {
      checksum: 'TEXT',
      encrypted: 'INTEGER NOT NULL DEFAULT 0',
    });
  }

  _ensureColumns(tableName, columnsDef) {
    const existing = new Set(
      this.db.prepare(`PRAGMA table_info(${tableName})`).all().map((c) => c.name)
    );
    for (const [col, def] of Object.entries(columnsDef)) {
      if (!existing.has(col)) {
        this.db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${col} ${def}`);
      }
    }
  }

  close() {
    if (this.db) {
      this.db.close();
    }
  }

  _parseSettings(row) {
    let modules = {};
    try {
      modules = JSON.parse(row.modules_json || '{}');
    } catch {
      modules = {};
    }
    const mergedModules = {};
    for (const key of GUARD_MODULE_NAMES) {
      mergedModules[key] = {
        enabled: modules[key]?.enabled ?? DEFAULT_MODULES[key].enabled,
        punishment: PUNISHMENT_TYPES.includes(modules[key]?.punishment)
          ? modules[key].punishment
          : DEFAULT_MODULES[key].punishment,
      };
    }
    let panicSnapshot = null;
    if (row.panic_snapshot_json) {
      try {
        panicSnapshot = JSON.parse(row.panic_snapshot_json);
      } catch {
        panicSnapshot = null;
      }
    }
    return {
      ...row,
      modules: mergedModules,
      panicSnapshot,
      auto_unban: Boolean(row.auto_unban),
      panic_active: Boolean(row.panic_active),
      dry_run: Boolean(row.dry_run),
      ghost_ping_guard: row.ghost_ping_guard === undefined ? true : Boolean(row.ghost_ping_guard),
      invite_tracker: row.invite_tracker === undefined ? true : Boolean(row.invite_tracker),
    };
  }

  getSettings(guildId) {
    let row = this.db.prepare('SELECT * FROM settings WHERE guild_id = ?').get(guildId);
    if (!row) {
      const now = Date.now();
      this.db
        .prepare(
          `INSERT INTO settings (guild_id, modules_json, updated_at)
           VALUES (?, ?, ?)`
        )
        .run(guildId, JSON.stringify(DEFAULT_MODULES), now);
      row = this.db.prepare('SELECT * FROM settings WHERE guild_id = ?').get(guildId);
    }
    return this._parseSettings(row);
  }

  updateSettings(guildId, patch) {
    const current = this.getSettings(guildId);
    const allowedColumns = [
      'category_id',
      'guard_log_id',
      'guard_kritik_id',
      'whitelist_log_id',
      'blacklist_log_id',
      'backup_log_id',
      'raid_log_id',
      'jail_role_id',
      'modules_json',
      'alt_account_days',
      'alt_account_action',
      'raid_threshold',
      'raid_window_sec',
      'spam_threshold',
      'spam_window_sec',
      'mention_threshold',
      'auto_unban',
      'panic_active',
      'panic_snapshot_json',
      'dry_run',
      'vanity_url',
      'backup_interval_min',
      'honeypot_channel_id',
      'honeypot_action',
      'antinuke_threshold',
      'antinuke_window_sec',
      'ghost_ping_guard',
      'invite_tracker',
      'link_flood_limit',
    ];
    const sets = [];
    const values = [];
    for (const [key, val] of Object.entries(patch)) {
      if (!allowedColumns.includes(key)) continue;
      sets.push(`${key} = ?`);
      if (typeof val === 'boolean') {
        values.push(val ? 1 : 0);
      } else {
        values.push(val);
      }
    }
    if (sets.length === 0) return current;
    sets.push('updated_at = ?');
    values.push(Date.now());
    values.push(guildId);
    this.db.prepare(`UPDATE settings SET ${sets.join(', ')} WHERE guild_id = ?`).run(...values);
    return this.getSettings(guildId);
  }

  getModuleConfig(guildId, moduleName) {
    const settings = this.getSettings(guildId);
    return settings.modules[moduleName] || { enabled: true, punishment: 'REMOVE_ROLES' };
  }

  setModuleConfig(guildId, moduleName, enabled, punishment) {
    if (!GUARD_MODULE_NAMES.includes(moduleName)) {
      throw new Error(`Geçersiz modül: ${moduleName}`);
    }
    const settings = this.getSettings(guildId);
    const nextModules = { ...settings.modules };
    const prev = nextModules[moduleName] || DEFAULT_MODULES[moduleName];
    nextModules[moduleName] = {
      enabled: typeof enabled === 'boolean' ? enabled : prev.enabled,
      punishment: punishment && PUNISHMENT_TYPES.includes(punishment) ? punishment : prev.punishment,
    };
    return this.updateSettings(guildId, { modules_json: JSON.stringify(nextModules) });
  }

  // ==================== WHITELIST ====================

  addWhitelist({ guildId, targetId, targetType, module, quotaLimit = null, quotaWindowSec = null, expiresAt = null, addedBy }) {
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO whitelist (guild_id, target_id, target_type, module, quota_limit, quota_window_sec, expires_at, added_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(guild_id, target_id, module) DO UPDATE SET
           target_type = excluded.target_type,
           quota_limit = excluded.quota_limit,
           quota_window_sec = excluded.quota_window_sec,
           expires_at = excluded.expires_at,
           added_by = excluded.added_by,
           created_at = excluded.created_at`
      )
      .run(guildId, targetId, targetType, module, quotaLimit, quotaWindowSec, expiresAt, addedBy, now);
    return this.db
      .prepare('SELECT * FROM whitelist WHERE guild_id = ? AND target_id = ? AND module = ?')
      .get(guildId, targetId, module);
  }

  removeWhitelist(guildId, targetId, module = null) {
    if (module) {
      return this.db
        .prepare('DELETE FROM whitelist WHERE guild_id = ? AND target_id = ? AND module = ?')
        .run(guildId, targetId, module).changes;
    }
    return this.db
      .prepare('DELETE FROM whitelist WHERE guild_id = ? AND target_id = ?')
      .run(guildId, targetId).changes;
  }

  resetWhitelist(guildId, targetId) {
    const tx = this.db.transaction(() => {
      const removed = this.db
        .prepare('DELETE FROM whitelist WHERE guild_id = ? AND target_id = ?')
        .run(guildId, targetId).changes;
      const usageRemoved = this.db
        .prepare('DELETE FROM whitelist_usage WHERE guild_id = ? AND target_id = ?')
        .run(guildId, targetId).changes;
      return { removed, usageRemoved };
    });
    return tx();
  }

  getWhitelistForTarget(guildId, targetId) {
    const now = Date.now();
    return this.db
      .prepare(
        `SELECT * FROM whitelist
         WHERE guild_id = ? AND target_id = ? AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY created_at DESC`
      )
      .all(guildId, targetId, now);
  }

  getWhitelistForTargets(guildId, targetIds) {
    if (!targetIds.length) return [];
    const now = Date.now();
    const placeholders = targetIds.map(() => '?').join(',');
    return this.db
      .prepare(
        `SELECT * FROM whitelist
         WHERE guild_id = ? AND target_id IN (${placeholders}) AND (expires_at IS NULL OR expires_at > ?)`
      )
      .all(guildId, ...targetIds, now);
  }

  listWhitelist(guildId) {
    const now = Date.now();
    return this.db
      .prepare(
        `SELECT * FROM whitelist
         WHERE guild_id = ? AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY target_type ASC, target_id ASC, module ASC`
      )
      .all(guildId, now);
  }

  purgeExpiredWhitelist(now = Date.now()) {
    const expired = this.db
      .prepare('SELECT * FROM whitelist WHERE expires_at IS NOT NULL AND expires_at <= ?')
      .all(now);
    if (expired.length > 0) {
      this.db
        .prepare('DELETE FROM whitelist WHERE expires_at IS NOT NULL AND expires_at <= ?')
        .run(now);
    }
    const oldUsageCutoff = now - 24 * 60 * 60 * 1000;
    this.db.prepare('DELETE FROM whitelist_usage WHERE timestamp < ?').run(oldUsageCutoff);
    return expired;
  }

  recordWhitelistUsage(guildId, targetId, module) {
    this.db
      .prepare('INSERT INTO whitelist_usage (guild_id, target_id, module, timestamp) VALUES (?, ?, ?, ?)')
      .run(guildId, targetId, module, Date.now());
  }

  countWhitelistUsage(guildId, targetId, module, windowSec) {
    const since = Date.now() - windowSec * 1000;
    const row = this.db
      .prepare(
        'SELECT COUNT(*) AS cnt FROM whitelist_usage WHERE guild_id = ? AND target_id = ? AND module = ? AND timestamp >= ?'
      )
      .get(guildId, targetId, module, since);
    return row ? row.cnt : 0;
  }

  getUsageSummaryForTarget(guildId, targetId, windowSec = 3600) {
    const since = Date.now() - windowSec * 1000;
    return this.db
      .prepare(
        `SELECT module, COUNT(*) AS cnt, MAX(timestamp) AS last_used
         FROM whitelist_usage
         WHERE guild_id = ? AND target_id = ? AND timestamp >= ?
         GROUP BY module`
      )
      .all(guildId, targetId, since);
  }

  // ==================== BLACKLIST ====================

  addBlacklist({ guildId, targetId, type, reason, evidence = null, severity = 'HIGH', expiresAt = null, addedBy }) {
    const normalizedTarget = type === 'USER' || type === 'BOT' ? String(targetId).trim() : String(targetId).trim().toLowerCase();
    const existing = this.db
      .prepare('SELECT id FROM blacklist WHERE guild_id = ? AND type = ? AND LOWER(target_id) = LOWER(?)')
      .get(guildId, type, normalizedTarget);
    const now = Date.now();
    if (existing) {
      this.db
        .prepare(
          `UPDATE blacklist
           SET reason = ?, evidence = ?, severity = ?, expires_at = ?, added_by = ?, created_at = ?
           WHERE id = ?`
        )
        .run(reason, evidence, severity, expiresAt, addedBy, now, existing.id);
      return this.db.prepare('SELECT * FROM blacklist WHERE id = ?').get(existing.id);
    }
    const info = this.db
      .prepare(
        `INSERT INTO blacklist (guild_id, target_id, type, reason, evidence, severity, expires_at, added_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(guildId, normalizedTarget, type, reason, evidence, severity, expiresAt, addedBy, now);
    return this.db.prepare('SELECT * FROM blacklist WHERE id = ?').get(info.lastInsertRowid);
  }

  removeBlacklist(guildId, identifier) {
    const str = String(identifier).trim();
    if (/^\d+$/.test(str)) {
      const byId = this.db
        .prepare('SELECT * FROM blacklist WHERE guild_id = ? AND id = ?')
        .get(guildId, Number(str));
      if (byId) {
        this.db.prepare('DELETE FROM blacklist WHERE id = ?').run(byId.id);
        return byId;
      }
    }
    const byTarget = this.db
      .prepare('SELECT * FROM blacklist WHERE guild_id = ? AND LOWER(target_id) = LOWER(?)')
      .get(guildId, str);
    if (byTarget) {
      this.db.prepare('DELETE FROM blacklist WHERE id = ?').run(byTarget.id);
      return byTarget;
    }
    return null;
  }

  findBlacklist(guildId, targetId, type = null) {
    const now = Date.now();
    const cleaned = String(targetId).trim();
    if (type) {
      return this.db
        .prepare(
          `SELECT * FROM blacklist
           WHERE guild_id = ? AND type = ? AND LOWER(target_id) = LOWER(?) AND (expires_at IS NULL OR expires_at > ?)
           LIMIT 1`
        )
        .get(guildId, type, cleaned, now);
    }
    return this.db
      .prepare(
        `SELECT * FROM blacklist
         WHERE guild_id = ? AND LOWER(target_id) = LOWER(?) AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY created_at DESC`
      )
      .all(guildId, cleaned, now);
  }

  getActiveContentBlacklist(guildId) {
    const now = Date.now();
    return this.db
      .prepare(
        `SELECT * FROM blacklist
         WHERE guild_id = ? AND type IN ('WORD', 'DOMAIN', 'INVITE') AND (expires_at IS NULL OR expires_at > ?)`
      )
      .all(guildId, now);
  }

  listBlacklist(guildId, type = null) {
    const now = Date.now();
    if (type && BLACKLIST_TYPES.includes(type)) {
      return this.db
        .prepare(
          `SELECT * FROM blacklist
           WHERE guild_id = ? AND type = ? AND (expires_at IS NULL OR expires_at > ?)
           ORDER BY created_at DESC`
        )
        .all(guildId, type, now);
    }
    return this.db
      .prepare(
        `SELECT * FROM blacklist
         WHERE guild_id = ? AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY created_at DESC`
      )
      .all(guildId, now);
  }

  clearBlacklist(guildId, type) {
    if (type === 'ALL') {
      return this.db.prepare('DELETE FROM blacklist WHERE guild_id = ?').run(guildId).changes;
    }
    return this.db.prepare('DELETE FROM blacklist WHERE guild_id = ? AND type = ?').run(guildId, type).changes;
  }

  purgeExpiredBlacklist(now = Date.now()) {
    const expired = this.db
      .prepare('SELECT * FROM blacklist WHERE expires_at IS NOT NULL AND expires_at <= ?')
      .all(now);
    if (expired.length > 0) {
      this.db.prepare('DELETE FROM blacklist WHERE expires_at IS NOT NULL AND expires_at <= ?').run(now);
    }
    return expired;
  }

  // ==================== JAILS ====================

  setJail(guildId, userId, savedRoles, reason, expiresAt = null) {
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO jails (guild_id, user_id, saved_roles_json, reason, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(guild_id, user_id) DO UPDATE SET
           saved_roles_json = excluded.saved_roles_json,
           reason = excluded.reason,
           expires_at = excluded.expires_at,
           created_at = excluded.created_at`
      )
      .run(guildId, userId, JSON.stringify(savedRoles || []), reason, expiresAt, now);
    return this.getJail(guildId, userId);
  }

  getJail(guildId, userId) {
    const row = this.db
      .prepare('SELECT * FROM jails WHERE guild_id = ? AND user_id = ?')
      .get(guildId, userId);
    if (!row) return null;
    let savedRoles = [];
    try {
      savedRoles = JSON.parse(row.saved_roles_json || '[]');
    } catch {
      savedRoles = [];
    }
    return { ...row, savedRoles };
  }

  deleteJail(guildId, userId) {
    return this.db.prepare('DELETE FROM jails WHERE guild_id = ? AND user_id = ?').run(guildId, userId).changes;
  }

  countJails(guildId) {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM jails WHERE guild_id = ?').get(guildId);
    return row ? row.cnt : 0;
  }

  getExpiredJails(now = Date.now()) {
    return this.db
      .prepare('SELECT * FROM jails WHERE expires_at IS NOT NULL AND expires_at <= ?')
      .all(now);
  }

  // ==================== BACKUPS ====================

  _parseBackup(row) {
    if (!row) return null;
    const safeParse = (s, fallback) => {
      try {
        return JSON.parse(s);
      } catch {
        return fallback;
      }
    };
    return {
      ...row,
      pinned: Boolean(row.pinned),
      guildData: safeParse(row.guild_data_json, {}),
      channels: safeParse(row.channels_json, []),
      roles: safeParse(row.roles_json, []),
      memberRoles: safeParse(row.member_roles_json, {}),
      emojis: safeParse(row.emojis_json, []),
    };
  }

  createBackup({ guildId, name, type, guildData, channels, roles, memberRoles, emojis, createdBy, filePath = null, checksum = null, encrypted = false }) {
    const now = Date.now();
    const info = this.db
      .prepare(
        `INSERT INTO backups
         (guild_id, name, type, pinned, guild_data_json, channels_json, roles_json, member_roles_json, emojis_json, file_path, checksum, encrypted, created_at, created_by)
         VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        guildId,
        name,
        type,
        JSON.stringify(guildData),
        JSON.stringify(channels),
        JSON.stringify(roles),
        JSON.stringify(memberRoles),
        JSON.stringify(emojis),
        filePath,
        checksum,
        encrypted ? 1 : 0,
        now,
        createdBy
      );
    return this.getBackup(guildId, Number(info.lastInsertRowid));
  }

  updateBackupFilePath(id, filePath, checksum = null, encrypted = false) {
    this.db
      .prepare('UPDATE backups SET file_path = ?, checksum = COALESCE(?, checksum), encrypted = ? WHERE id = ?')
      .run(filePath, checksum, encrypted ? 1 : 0, id);
  }

  getBackup(guildId, id) {
    const row = this.db
      .prepare('SELECT * FROM backups WHERE guild_id = ? AND id = ?')
      .get(guildId, Number(id));
    return this._parseBackup(row);
  }

  getLatestBackup(guildId) {
    const row = this.db
      .prepare('SELECT * FROM backups WHERE guild_id = ? ORDER BY created_at DESC, id DESC LIMIT 1')
      .get(guildId);
    return this._parseBackup(row);
  }

  getLatestAutoBackup(guildId) {
    const row = this.db
      .prepare("SELECT * FROM backups WHERE guild_id = ? AND type = 'AUTO' ORDER BY created_at DESC, id DESC LIMIT 1")
      .get(guildId);
    return this._parseBackup(row);
  }

  listBackups(guildId) {
    return this.db
      .prepare(
        `SELECT id, guild_id, name, type, pinned, file_path, created_at, created_by,
                length(channels_json) AS channels_size,
                length(roles_json) AS roles_size,
                channels_json, roles_json, member_roles_json, emojis_json
         FROM backups
         WHERE guild_id = ?
         ORDER BY pinned DESC, created_at DESC, id DESC`
      )
      .all(guildId)
      .map((r) => {
        let chCount = 0;
        let rlCount = 0;
        let mrCount = 0;
        let emCount = 0;
        try { chCount = JSON.parse(r.channels_json).length; } catch {}
        try { rlCount = JSON.parse(r.roles_json).length; } catch {}
        try { mrCount = Object.keys(JSON.parse(r.member_roles_json)).length; } catch {}
        try { emCount = JSON.parse(r.emojis_json).length; } catch {}
        return {
          id: r.id,
          guild_id: r.guild_id,
          name: r.name,
          type: r.type,
          pinned: Boolean(r.pinned),
          file_path: r.file_path,
          created_at: r.created_at,
          created_by: r.created_by,
          channelCount: chCount,
          roleCount: rlCount,
          memberCount: mrCount,
          emojiCount: emCount,
        };
      });
  }

  togglePinBackup(guildId, id) {
    const row = this.db
      .prepare('SELECT id, pinned FROM backups WHERE guild_id = ? AND id = ?')
      .get(guildId, Number(id));
    if (!row) return null;
    const next = row.pinned ? 0 : 1;
    this.db.prepare('UPDATE backups SET pinned = ? WHERE id = ?').run(next, row.id);
    return { id: row.id, pinned: Boolean(next) };
  }

  deleteBackup(guildId, id) {
    const row = this.db
      .prepare('SELECT * FROM backups WHERE guild_id = ? AND id = ?')
      .get(guildId, Number(id));
    if (!row) return null;
    this.db.prepare('DELETE FROM backups WHERE id = ?').run(row.id);
    return row;
  }

  pruneBackups(guildId, keepLastCount = 24, keepDays = 14) {
    const cutoff = Date.now() - keepDays * 24 * 60 * 60 * 1000;
    const rows = this.db
      .prepare(
        `SELECT id, file_path, created_at FROM backups
         WHERE guild_id = ? AND type IN ('AUTO', 'DELTA') AND pinned = 0
         ORDER BY created_at DESC, id DESC`
      )
      .all(guildId);
    const toDelete = [];
    rows.forEach((row, index) => {
      if (index >= keepLastCount && row.created_at < cutoff) {
        toDelete.push(row);
      }
    });
    const delStmt = this.db.prepare('DELETE FROM backups WHERE id = ?');
    const tx = this.db.transaction(() => {
      for (const item of toDelete) {
        delStmt.run(item.id);
      }
    });
    tx();
    return toDelete;
  }

  countBackups(guildId) {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM backups WHERE guild_id = ?').get(guildId);
    return row ? row.cnt : 0;
  }

  // ==================== INCIDENT LOGS ====================

  logIncident(guildId, module, executorId, targetId, actionTaken, details) {
    const info = this.db
      .prepare(
        `INSERT INTO incident_logs (guild_id, module, executor_id, target_id, action_taken, details, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        guildId,
        module,
        executorId || null,
        targetId || null,
        actionTaken,
        String(details || '').slice(0, 1800),
        Date.now()
      );
    return Number(info.lastInsertRowid);
  }

  getRecentIncidents(guildId, limit = 10) {
    return this.db
      .prepare('SELECT * FROM incident_logs WHERE guild_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(guildId, limit);
  }

  countIncidents(guildId) {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM incident_logs WHERE guild_id = ?').get(guildId);
    return row ? row.cnt : 0;
  }

  searchIncidents(guildId, moduleFilter = null, limit = 100) {
    if (moduleFilter) {
      return this.db
        .prepare('SELECT * FROM incident_logs WHERE guild_id = ? AND module = ? ORDER BY created_at DESC LIMIT ?')
        .all(guildId, moduleFilter, limit);
    }
    return this.db
      .prepare('SELECT * FROM incident_logs WHERE guild_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(guildId, limit);
  }

  getIncidentStats(guildId, hours = 24) {
    const since = Date.now() - hours * 60 * 60 * 1000;
    const total = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM incident_logs WHERE guild_id = ? AND created_at >= ?')
      .get(guildId, since)?.cnt || 0;
    const byModule = this.db
      .prepare(
        `SELECT module, COUNT(*) AS cnt
         FROM incident_logs
         WHERE guild_id = ? AND created_at >= ?
         GROUP BY module
         ORDER BY cnt DESC
         LIMIT 10`
      )
      .all(guildId, since);
    const byExecutor = this.db
      .prepare(
        `SELECT executor_id, COUNT(*) AS cnt
         FROM incident_logs
         WHERE guild_id = ? AND created_at >= ? AND executor_id IS NOT NULL
         GROUP BY executor_id
         ORDER BY cnt DESC
         LIMIT 5`
      )
      .all(guildId, since);
    return { total, byModule, byExecutor, hours };
  }

  // ==================== RISK SCORES & SECURITY EVENTS ====================

  addRiskScore(guildId, userId, points, category, details) {
    const now = Date.now();
    const tx = this.db.transaction(() => {
      const existing = this.db
        .prepare('SELECT * FROM risk_scores WHERE guild_id = ? AND user_id = ?')
        .get(guildId, userId);
      const nextScore = Math.max(0, (existing?.score || 0) + points);
      const nextStrikes = (existing?.strikes || 0) + (points > 0 ? 1 : 0);
      this.db
        .prepare(
          `INSERT INTO risk_scores (guild_id, user_id, score, strikes, last_reason, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(guild_id, user_id) DO UPDATE SET
             score = excluded.score,
             strikes = excluded.strikes,
             last_reason = excluded.last_reason,
             updated_at = excluded.updated_at`
        )
        .run(guildId, userId, nextScore, nextStrikes, String(details || category).slice(0, 300), now);
      this.db
        .prepare(
          `INSERT INTO security_events (guild_id, user_id, category, points, details, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(guildId, userId, category, points, String(details || '').slice(0, 500), now);
      return { userId, score: nextScore, strikes: nextStrikes, lastReason: details, updatedAt: now };
    });
    return tx();
  }

  getRiskScore(guildId, userId) {
    return (
      this.db
        .prepare('SELECT * FROM risk_scores WHERE guild_id = ? AND user_id = ?')
        .get(guildId, userId) || { guild_id: guildId, user_id: userId, score: 0, strikes: 0, last_reason: null, updated_at: null }
    );
  }

  resetRiskScore(guildId, userId) {
    this.db.prepare('DELETE FROM risk_scores WHERE guild_id = ? AND user_id = ?').run(guildId, userId);
    this.db.prepare('DELETE FROM security_events WHERE guild_id = ? AND user_id = ?').run(guildId, userId);
    return true;
  }

  getTopRiskyUsers(guildId, limit = 10) {
    return this.db
      .prepare('SELECT * FROM risk_scores WHERE guild_id = ? AND score > 0 ORDER BY score DESC, updated_at DESC LIMIT ?')
      .all(guildId, limit);
  }

  countRiskyUsers(guildId, minScore = 1) {
    return (
      this.db
        .prepare('SELECT COUNT(*) AS cnt FROM risk_scores WHERE guild_id = ? AND score >= ?')
        .get(guildId, minScore)?.cnt || 0
    );
  }

  getRecentSecurityEvents(guildId, userId, limit = 8) {
    return this.db
      .prepare('SELECT * FROM security_events WHERE guild_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(guildId, userId, limit);
  }

  decayRiskScores(guildId, decayAmount = 10, olderThanMs = 24 * 60 * 60 * 1000) {
    const cutoff = Date.now() - olderThanMs;
    this.db
      .prepare(
        `UPDATE risk_scores
         SET score = MAX(0, score - ?), updated_at = ?
         WHERE guild_id = ? AND score > 0 AND updated_at < ?`
      )
      .run(decayAmount, Date.now(), guildId, cutoff);
    this.db
      .prepare('DELETE FROM risk_scores WHERE guild_id = ? AND score <= 0 AND strikes <= 0')
      .run(guildId);
  }

  // ==================== STAFF / SECURITY NOTES ====================

  addSecurityNote(guildId, userId, note, authorId) {
    const info = this.db
      .prepare(
        'INSERT INTO appeals_notes (guild_id, user_id, note, author_id, created_at) VALUES (?, ?, ?, ?, ?)'
      )
      .run(guildId, userId, String(note).slice(0, 500), authorId, Date.now());
    return Number(info.lastInsertRowid);
  }

  getSecurityNotes(guildId, userId) {
    return this.db
      .prepare('SELECT * FROM appeals_notes WHERE guild_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 15')
      .all(guildId, userId);
  }

  deleteSecurityNote(guildId, noteId) {
    return this.db
      .prepare('DELETE FROM appeals_notes WHERE guild_id = ? AND id = ?')
      .run(guildId, Number(noteId)).changes;
  }
}

module.exports = {
  GuardDatabase,
  WHITELIST_MODULES,
  GUARD_MODULE_NAMES,
  DEFAULT_MODULES,
  PUNISHMENT_TYPES,
  BLACKLIST_TYPES,
  SEVERITY_TYPES,
};
