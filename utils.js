const {
  EmbedBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  PermissionFlagsBits,
} = require('discord.js');

const COLORS = {
  GUARD: 0x1e88e5,
  CRITICAL: 0xd50000,
  SUCCESS: 0x00c853,
  WARN: 0xffab00,
  INFO: 0x546e7a,
  BACKUP: 0x6a1b9a,
  BLACKLIST: 0x212121,
  WHITELIST: 0x00897b,
  RAID: 0xff3d00,
};

const DANGEROUS_PERMISSIONS = [
  PermissionFlagsBits.Administrator,
  PermissionFlagsBits.BanMembers,
  PermissionFlagsBits.KickMembers,
  PermissionFlagsBits.ManageRoles,
  PermissionFlagsBits.ManageChannels,
  PermissionFlagsBits.ManageGuild,
  PermissionFlagsBits.ManageWebhooks,
  PermissionFlagsBits.MentionEveryone,
  PermissionFlagsBits.ModerateMembers,
];

const DANGEROUS_PERM_NAMES = {
  [PermissionFlagsBits.Administrator.toString()]: 'Administrator',
  [PermissionFlagsBits.BanMembers.toString()]: 'BanMembers',
  [PermissionFlagsBits.KickMembers.toString()]: 'KickMembers',
  [PermissionFlagsBits.ManageRoles.toString()]: 'ManageRoles',
  [PermissionFlagsBits.ManageChannels.toString()]: 'ManageChannels',
  [PermissionFlagsBits.ManageGuild.toString()]: 'ManageGuild',
  [PermissionFlagsBits.ManageWebhooks.toString()]: 'ManageWebhooks',
  [PermissionFlagsBits.MentionEveryone.toString()]: 'MentionEveryone',
  [PermissionFlagsBits.ModerateMembers.toString()]: 'ModerateMembers',
};

const SETUP_CHANNELS = [
  { key: 'guard_log_id', name: 'guard-log', topic: 'Vatan Roleplay — Genel güvenlik olayları ve müdahale kayıtları.' },
  { key: 'guard_kritik_id', name: 'guard-kritik', topic: 'Vatan Roleplay — Kritik saldırı, Vanity URL, Self-Guard ve yetki yükseltme alarmları.' },
  { key: 'whitelist_log_id', name: 'whitelist-log', topic: 'Vatan Roleplay — Güvenli liste ekleme, çıkarma, kota ve süre bitiş kayıtları.' },
  { key: 'blacklist_log_id', name: 'blacklist-log', topic: 'Vatan Roleplay — Kara liste engellemeleri, yasaklı kelime/domain/davet logları.' },
  { key: 'backup_log_id', name: 'backup-log', topic: 'Vatan Roleplay — Otomatik, delta ve manuel yedekleme / geri yükleme kayıtları.' },
  { key: 'raid_log_id', name: 'raid-log', topic: 'Vatan Roleplay — Raid, alt-hesap, spam, flood ve panic modu kayıtları.' },
];

const INVITE_REGEX = /(?:https?:\/\/)?(?:www\.)?(?:discord\.(?:gg|io|me|li|com\/invite)|discordapp\.com\/invite|dsc\.gg)\/[a-zA-Z0-9-]{2,}/gi;
const URL_REGEX = /https?:\/\/[^\s<>"{}|\\^`[\]]+/gi;
const SCAM_KEYWORDS = [
  'free-nitro',
  'freenitro',
  'discord-nitro',
  'dlscord',
  'discorcl',
  'discord-gift',
  'discordapp-gift',
  'steam-gift',
  'steamcommunity-nitro',
  'airdrop-nitro',
  'free-steam',
  'stearncommunity',
  'discrod',
];

function getOwnerIds() {
  const raw = process.env.OWNER_IDS || '';
  return raw
    .split(',')
    .map((id) => id.trim())
    .filter((id) => /^\d{15,22}$/.test(id));
}

function isOwner(userId) {
  if (!userId) return false;
  return getOwnerIds().includes(String(userId));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function safeIdExtract(input) {
  if (!input) return '';
  const match = String(input).match(/\d{15,22}/);
  return match ? match[0] : String(input).trim();
}

function hasDangerousPermissions(bitfield) {
  const bits = BigInt(bitfield || 0);
  return DANGEROUS_PERMISSIONS.some((perm) => (bits & perm) === perm);
}

function getAddedDangerousPermissions(oldBitfield, newBitfield) {
  const oldBits = BigInt(oldBitfield || 0);
  const newBits = BigInt(newBitfield || 0);
  const added = [];
  for (const perm of DANGEROUS_PERMISSIONS) {
    if ((oldBits & perm) !== perm && (newBits & perm) === perm) {
      added.push(DANGEROUS_PERM_NAMES[perm.toString()] || perm.toString());
    }
  }
  return added;
}

function parseDuration(input) {
  if (!input) return null;
  const cleaned = String(input).trim().toLowerCase();
  if (['permanent', 'perm', 'kalici', 'kalıcı', 'sinirsiz', 'sınırsız', '0', 'never'].includes(cleaned)) {
    return null;
  }
  const match = cleaned.match(/^(\d+)\s*(s|sn|sec|m|dk|min|h|sa|hour|d|g|gun|gün|day|w|hft|week)$/);
  if (!match) {
    throw new Error('Geçersiz süre formatı. Örnek: `30m`, `1h`, `1d`, `7d`, `permanent`');
  }
  const value = Number(match[1]);
  const unit = match[2];
  if (value <= 0) return null;
  const multipliers = {
    s: 1000,
    sn: 1000,
    sec: 1000,
    m: 60 * 1000,
    dk: 60 * 1000,
    min: 60 * 1000,
    h: 60 * 60 * 1000,
    sa: 60 * 60 * 1000,
    hour: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
    g: 24 * 60 * 60 * 1000,
    gun: 24 * 60 * 60 * 1000,
    'gün': 24 * 60 * 60 * 1000,
    day: 24 * 60 * 60 * 1000,
    w: 7 * 24 * 60 * 60 * 1000,
    hft: 7 * 24 * 60 * 60 * 1000,
    week: 7 * 24 * 60 * 60 * 1000,
  };
  return value * multipliers[unit];
}

function formatDuration(ms) {
  if (!ms || ms <= 0) return 'Kalıcı';
  const totalSec = Math.floor(ms / 1000);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;
  const parts = [];
  if (days > 0) parts.push(`${days} gün`);
  if (hours > 0) parts.push(`${hours} saat`);
  if (minutes > 0) parts.push(`${minutes} dk`);
  if (seconds > 0 && parts.length === 0) parts.push(`${seconds} sn`);
  return parts.join(' ') || '0 sn';
}

function formatTimestamp(ms, style = 'R') {
  if (!ms) return 'Kalıcı';
  return `<t:${Math.floor(ms / 1000)}:${style}>`;
}

function formatError(err) {
  if (!err) return 'Bilinmeyen hata';
  return String(err.message || err).slice(0, 300);
}

function createEmbed({ title, description = null, color = COLORS.GUARD, fields = [], footer = null, thumbnail = null }) {
  const embed = new EmbedBuilder()
    .setColor(color)
    .setTimestamp()
    .setFooter({ text: footer || 'Vatan Roleplay • Guard & Güvenlik Sistemi' });
  if (title) embed.setTitle(String(title).slice(0, 256));
  if (description) embed.setDescription(String(description).slice(0, 4096));
  if (thumbnail) embed.setThumbnail(thumbnail);
  if (Array.isArray(fields) && fields.length > 0) {
    embed.addFields(
      fields.slice(0, 25).map((f) => ({
        name: String(f.name || 'Bilgi').slice(0, 256),
        value: String(f.value || '-').slice(0, 1024),
        inline: Boolean(f.inline),
      }))
    );
  }
  return embed;
}

class ActionLock {
  constructor() {
    this.locks = new Map();
  }

  acquire(key, ttlMs = 15000) {
    const now = Date.now();
    const existing = this.locks.get(key);
    if (existing && existing > now) {
      return false;
    }
    this.locks.set(key, now + ttlMs);
    return true;
  }

  release(key) {
    this.locks.delete(key);
  }

  async runExclusive(key, fn, ttlMs = 15000) {
    if (!this.acquire(key, ttlMs)) {
      return { locked: true, result: undefined };
    }
    try {
      const result = await fn();
      return { locked: false, result };
    } finally {
      this.release(key);
    }
  }
}

class TaskQueue {
  constructor() {
    this.chain = Promise.resolve();
  }

  enqueue(taskFn) {
    const next = this.chain.then(() => taskFn()).catch((err) => {
      console.error('[TaskQueue] Görev hatası:', formatError(err));
      throw err;
    });
    this.chain = next.catch(() => {});
    return next;
  }
}

async function findAuditExecutor(guild, auditType, targetId, { retries = 3, windowMs = 3000, delayMs = 450 } = {}) {
  for (let attempt = 0; attempt < retries; attempt++) {
    try {
      const fetched = await guild.fetchAuditLogs({ type: auditType, limit: 8 });
      const now = Date.now();
      const entry = fetched.entries.find((e) => {
        const age = now - e.createdTimestamp;
        if (age > windowMs + attempt * 1000) return false;
        if (targetId === null) return true;
        return e.target?.id === targetId;
      });
      if (entry && entry.executor) {
        return { executor: entry.executor, entry };
      }
    } catch (err) {
      if (err?.code === 50013) return null;
    }
    if (attempt < retries - 1) {
      await sleep(delayMs);
    }
  }
  return null;
}

async function sendWebhookLog(embed) {
  const webhookUrl = (process.env.WEBHOOK_LOG_URL || '').trim();
  if (!webhookUrl || !webhookUrl.startsWith('https://')) return false;
  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'Vatan Roleplay Guard',
        embeds: [embed.toJSON()],
      }),
    });
    return res.ok;
  } catch (err) {
    console.error('[Webhook] Gönderim hatası:', formatError(err));
    return false;
  }
}

async function notifyOwners(client, embed) {
  const owners = getOwnerIds();
  for (const ownerId of owners) {
    try {
      const user = await client.users.fetch(ownerId);
      if (user) {
        await user.send({ embeds: [embed] });
      }
    } catch {
      // Owner DM kapalı olabilir; sessizce devam et.
    }
  }
}

async function sendLog(guild, db, channelKey, embed, { critical = false, components = [] } = {}) {
  try {
    const settings = db.getSettings(guild.id);
    const channelId = settings[channelKey];
    const msgPayload = { embeds: [embed] };
    if (Array.isArray(components) && components.length > 0) {
      msgPayload.components = components;
    }
    if (channelId) {
      const channel = guild.channels.cache.get(channelId) || (await guild.channels.fetch(channelId).catch(() => null));
      if (channel && channel.isTextBased()) {
        await channel.send(msgPayload).catch(() => {});
      }
    }
    if (critical && channelKey !== 'guard_kritik_id' && settings.guard_kritik_id) {
      const critCh =
        guild.channels.cache.get(settings.guard_kritik_id) ||
        (await guild.channels.fetch(settings.guard_kritik_id).catch(() => null));
      if (critCh && critCh.isTextBased()) {
        await critCh.send(msgPayload).catch(() => {});
      }
    }
    if (critical) {
      await sendWebhookLog(embed);
      await notifyOwners(guild.client, embed);
    }
  } catch (err) {
    console.error('[Logger] Log gönderim hatası:', formatError(err));
  }
}

async function checkWhitelist(db, guild, userId, moduleName, { consumeQuota = true } = {}) {
  if (!userId) return { allowed: false, reason: 'NO_USER' };
  if (isOwner(userId)) {
    return { allowed: true, reason: 'OWNER' };
  }
  if (userId === guild.client.user?.id) {
    return { allowed: true, reason: 'SELF_BOT' };
  }

  let memberRoleIds = [];
  const member =
    guild.members.cache.get(userId) ||
    (await guild.members.fetch(userId).catch(() => null));
  if (member) {
    memberRoleIds = Array.from(member.roles.cache.keys());
  }

  const targetIds = [userId, ...memberRoleIds];
  const entries = db.getWhitelistForTargets(guild.id, targetIds);
  if (!entries.length) {
    return { allowed: false, reason: 'NOT_WHITELISTED' };
  }

  const rank = (e) => {
    let score = 0;
    if (e.target_type === 'user') score += 10;
    if (e.module === moduleName) score += 5;
    if (e.quota_limit === null) score += 2;
    return score;
  };

  const candidates = entries
    .filter((e) => e.module === moduleName || e.module === 'FULL')
    .sort((a, b) => rank(b) - rank(a));

  if (!candidates.length) {
    return { allowed: false, reason: 'MODULE_NOT_WHITELISTED' };
  }

  const matched = candidates[0];
  if (matched.quota_limit !== null && matched.quota_window_sec !== null && matched.quota_limit > 0 && matched.quota_window_sec > 0) {
    const used = db.countWhitelistUsage(guild.id, userId, matched.module, matched.quota_window_sec);
    if (used >= matched.quota_limit) {
      return {
        allowed: false,
        reason: 'QUOTA_EXCEEDED',
        entry: matched,
        used,
        limit: matched.quota_limit,
        windowSec: matched.quota_window_sec,
      };
    }
    if (consumeQuota) {
      db.recordWhitelistUsage(guild.id, userId, matched.module);
    }
    return {
      allowed: true,
      reason: 'WHITELISTED',
      entry: matched,
      used: consumeQuota ? used + 1 : used,
      limit: matched.quota_limit,
      windowSec: matched.quota_window_sec,
    };
  }

  if (consumeQuota) {
    db.recordWhitelistUsage(guild.id, userId, matched.module);
  }
  return { allowed: true, reason: 'WHITELISTED', entry: matched };
}

function paginateItems(items, page = 1, perPage = 8) {
  const totalPages = Math.max(1, Math.ceil(items.length / perPage));
  const safePage = Math.min(Math.max(1, Number(page) || 1), totalPages);
  const start = (safePage - 1) * perPage;
  return {
    items: items.slice(start, start + perPage),
    page: safePage,
    totalPages,
    totalItems: items.length,
  };
}

function buildPaginationRow(customIdPrefix, page, totalPages, userId) {
  return new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setCustomId(`${customIdPrefix}:${Math.max(1, page - 1)}:${userId}`)
      .setLabel('Önceki')
      .setStyle(ButtonStyle.Secondary)
      .setDisabled(page <= 1),
    new ButtonBuilder()
      .setCustomId(`${customIdPrefix}_info:${page}:${userId}`)
      .setLabel(`Sayfa ${page} / ${totalPages}`)
      .setStyle(ButtonStyle.Primary)
      .setDisabled(true),
    new ButtonBuilder()
      .setCustomId(`${customIdPrefix}:${Math.min(totalPages, page + 1)}:${userId}`)
      .setLabel('Sonraki')
      .setStyle(ButtonStyle.Secondary)
      .setDisabled(page >= totalPages)
  );
}

function isDiscordInvite(text) {
  INVITE_REGEX.lastIndex = 0;
  return INVITE_REGEX.test(String(text || ''));
}

function extractUrls(text) {
  URL_REGEX.lastIndex = 0;
  return String(text || '').match(URL_REGEX) || [];
}

function countUrls(text) {
  return extractUrls(text).length;
}

function isScamText(text) {
  const lower = String(text || '').toLowerCase();
  const urls = extractUrls(lower);
  if (!urls.length) return false;
  return urls.some((url) => {
    if (url.includes('xn--')) return true;
    return SCAM_KEYWORDS.some((kw) => url.includes(kw));
  });
}

function chunkArray(arr, size) {
  const result = [];
  for (let i = 0; i < arr.length; i += size) {
    result.push(arr.slice(i, i + size));
  }
  return result;
}

module.exports = {
  COLORS,
  DANGEROUS_PERMISSIONS,
  DANGEROUS_PERM_NAMES,
  SETUP_CHANNELS,
  getOwnerIds,
  isOwner,
  sleep,
  safeIdExtract,
  hasDangerousPermissions,
  getAddedDangerousPermissions,
  parseDuration,
  formatDuration,
  formatTimestamp,
  formatError,
  createEmbed,
  ActionLock,
  TaskQueue,
  findAuditExecutor,
  sendWebhookLog,
  notifyOwners,
  sendLog,
  checkWhitelist,
  paginateItems,
  buildPaginationRow,
  isDiscordInvite,
  extractUrls,
  countUrls,
  isScamText,
  chunkArray,
};
