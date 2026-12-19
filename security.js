const { ActionRowBuilder, ButtonBuilder, ButtonStyle } = require('discord.js');
const { COLORS, createEmbed, formatTimestamp } = require('./utils');

// Unicode homoglyph (Kiril / Yunan / benzeri) harf dönüşüm tablosu
const HOMOGLYPH_MAP = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'к': 'k', 'м': 'm', 'т': 't', 'в': 'b', 'н': 'h',
  'А': 'a', 'Е': 'e', 'О': 'o', 'Р': 'p', 'С': 'c', 'У': 'y', 'Х': 'x', 'І': 'i', 'К': 'k', 'М': 'm', 'Т': 't', 'В': 'b', 'Н': 'h',
  'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'ι': 'i', 'κ': 'k',
  '０': '0', '１': '1', '２': '2', '３': '3', '４': '4', '５': '5', '６': '6', '７': '7', '８': '8', '９': '9',
  '𝐚': 'a', '𝐛': 'b', '𝐜': 'c', '𝐝': 'd', '𝐞': 'e', '𝐟': 'f', '𝐠': 'g', '𝐡': 'h', '𝐢': 'i', '𝐣': 'j',
};

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const RISK_WEIGHTS = {
  BLACKLIST_WORD: 25,
  BLACKLIST_DOMAIN: 40,
  BLACKLIST_INVITE: 40,
  SCAM_LINK: 70,
  INVITE_LINK: 25,
  SPAM_FLOOD: 20,
  MENTION_FLOOD: 30,
  EVERYONE_SPAM: 35,
  CAPS_FLOOD: 10,
  LINK_FLOOD: 20,
  GHOST_PING: 15,
  ALT_ACCOUNT: 25,
  HONEYPOT: 150,
  GUARD_VIOLATION: 65,
  QUOTA_BREACH: 80,
  ANTINUKE_SURGE: 150,
  MESSAGE_EDIT_BYPASS: 35,
};

const RISK_THRESHOLDS = {
  WARN: 40,
  TIMEOUT: 70,
  JAIL: 100,
  BAN: 140,
};

// Anti-Nuke Global Surge izleme belleği: Map<`${guildId}:${executorId}`, Array<{ module, timestamp }>>
const destructiveSurgeMap = new Map();

// Davet takipçisi önbelleği: Map<guildId, Map<code, { uses, inviterId }>>
const inviteCache = new Map();

function normalizeForFilter(input) {
  let str = String(input || '');
  str = str.replace(ZERO_WIDTH_REGEX, '');
  let mapped = '';
  for (const ch of str) {
    mapped += HOMOGLYPH_MAP[ch] || ch;
  }
  mapped = mapped
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
  const compact = mapped.replace(/[\s\-_.*]+/g, '');
  return { normalized: mapped, compact };
}

function getRiskBadge(score) {
  if (score >= RISK_THRESHOLDS.BAN) return '🔴 KRİTİK (Oto-Ban Eşiği)';
  if (score >= RISK_THRESHOLDS.JAIL) return '🟠 YÜKSEK (Oto-Jail Eşiği)';
  if (score >= RISK_THRESHOLDS.TIMEOUT) return '🟡 ORTA-YÜKSEK (Oto-Timeout Eşiği)';
  if (score >= RISK_THRESHOLDS.WARN) return '🔵 DİKKAT (Uyarı Eşiği)';
  if (score > 0) return '🟢 DÜŞÜK';
  return '⚪ TEMİZ';
}

function getAutoEscalationAction(score) {
  if (score >= RISK_THRESHOLDS.BAN) return 'BAN';
  if (score >= RISK_THRESHOLDS.JAIL) return 'JAIL';
  if (score >= RISK_THRESHOLDS.TIMEOUT) return 'TIMEOUT';
  return null;
}

function recordRiskEvent(db, guildId, userId, category, details, overridePoints = null) {
  const points = overridePoints !== null ? overridePoints : RISK_WEIGHTS[category] || 15;
  const updated = db.addRiskScore(guildId, userId, points, category, details);
  const escalation = getAutoEscalationAction(updated.score);
  return { ...updated, pointsAdded: points, escalation };
}

function recordDestructiveAction(db, guildId, executorId, moduleName) {
  const settings = db.getSettings(guildId);
  const threshold = Math.max(2, Number(settings.antinuke_threshold) || 4);
  const windowMs = Math.max(5, Number(settings.antinuke_window_sec) || 15) * 1000;
  const key = `${guildId}:${executorId}`;
  const now = Date.now();
  const events = (destructiveSurgeMap.get(key) || []).filter((e) => now - e.timestamp <= windowMs);
  events.push({ module: moduleName, timestamp: now });
  destructiveSurgeMap.set(key, events);

  if (events.length >= threshold) {
    destructiveSurgeMap.delete(key);
    return {
      triggered: true,
      count: events.length,
      windowSec: Math.round(windowMs / 1000),
      modules: [...new Set(events.map((e) => e.module))],
    };
  }
  return { triggered: false, count: events.length, threshold };
}

async function initInviteCache(guild) {
  try {
    const invites = await guild.invites.fetch();
    const map = new Map();
    for (const [, inv] of invites) {
      map.set(inv.code, {
        uses: inv.uses || 0,
        inviterId: inv.inviter?.id || null,
      });
    }
    inviteCache.set(guild.id, map);
    return map.size;
  } catch {
    return 0;
  }
}

function cacheInviteCreate(invite) {
  if (!invite?.guild) return;
  let map = inviteCache.get(invite.guild.id);
  if (!map) {
    map = new Map();
    inviteCache.set(invite.guild.id, map);
  }
  map.set(invite.code, {
    uses: invite.uses || 0,
    inviterId: invite.inviter?.id || null,
  });
}

function cacheInviteDelete(invite) {
  if (!invite?.guild) return;
  const map = inviteCache.get(invite.guild.id);
  if (map) map.delete(invite.code);
}

async function detectUsedInvite(guild) {
  const prevMap = inviteCache.get(guild.id);
  try {
    const invites = await guild.invites.fetch();
    const nextMap = new Map();
    let usedInvite = null;
    for (const [, inv] of invites) {
      const prev = prevMap?.get(inv.code);
      const currentUses = inv.uses || 0;
      if (prev && currentUses > prev.uses) {
        usedInvite = {
          code: inv.code,
          inviterId: inv.inviter?.id || prev.inviterId || null,
          uses: currentUses,
        };
      }
      nextMap.set(inv.code, {
        uses: currentUses,
        inviterId: inv.inviter?.id || null,
      });
    }
    inviteCache.set(guild.id, nextMap);
    return usedInvite;
  } catch {
    return null;
  }
}

function buildIncidentActionRow(targetUserId, { includePanic = false, panicActive = false } = {}) {
  const row = new ActionRowBuilder();
  if (targetUserId && /^\d{15,22}$/.test(String(targetUserId))) {
    row.addComponents(
      new ButtonBuilder()
        .setCustomId(`sec_ban:${targetUserId}`)
        .setLabel('Banla')
        .setStyle(ButtonStyle.Danger),
      new ButtonBuilder()
        .setCustomId(`sec_jail:${targetUserId}`)
        .setLabel('Karantinaya Al')
        .setStyle(ButtonStyle.Secondary),
      new ButtonBuilder()
        .setCustomId(`sec_strip:${targetUserId}`)
        .setLabel('Rolleri Sök')
        .setStyle(ButtonStyle.Secondary),
      new ButtonBuilder()
        .setCustomId(`sec_restore:${targetUserId}`)
        .setLabel('Rolleri İade Et')
        .setStyle(ButtonStyle.Success)
    );
  }
  if (includePanic) {
    row.addComponents(
      new ButtonBuilder()
        .setCustomId('sec_panic_toggle')
        .setLabel(panicActive ? 'Panic Kapat' : 'Panic Aç')
        .setStyle(panicActive ? ButtonStyle.Success : ButtonStyle.Danger)
    );
  }
  return row.components.length > 0 ? row : null;
}

function buildDailyDigestEmbed(guild, db, hours = 24) {
  const stats = db.getIncidentStats(guild.id, hours);
  const topRisky = db.getTopRiskyUsers(guild.id, 5);
  const settings = db.getSettings(guild.id);
  const latestBackup = db.getLatestBackup(guild.id);

  const moduleSummary = stats.byModule.length
    ? stats.byModule.map((m) => `• \`${m.module}\`: **${m.cnt}** olay`).join('\n')
    : 'Son dönemde olay kaydedilmedi.';

  const riskSummary = topRisky.length
    ? topRisky.map((u) => `• <@${u.user_id}> — **${u.score}** puan (${u.strikes} ihlal)`).join('\n')
    : 'Riskli kullanıcı bulunmuyor.';

  const execSummary = stats.byExecutor.length
    ? stats.byExecutor.map((e) => `• <@${e.executor_id}> — **${e.cnt}** olay`).join('\n')
    : 'Kayıt yok.';

  return createEmbed({
    title: `📊 Vatan Roleplay Güvenlik Özeti (Son ${hours} Saat)`,
    color: stats.total > 20 ? COLORS.CRITICAL : stats.total > 5 ? COLORS.WARN : COLORS.SUCCESS,
    fields: [
      { name: 'Toplam Olay', value: `**${stats.total}**`, inline: true },
      { name: 'Aktif Jail', value: `**${db.countJails(guild.id)}**`, inline: true },
      { name: 'Blacklist / WL', value: `${db.listBlacklist(guild.id).length} / ${db.listWhitelist(guild.id).length}`, inline: true },
      { name: 'Son Yedek', value: latestBackup ? `#${latestBackup.id} (${latestBackup.type}) • ${formatTimestamp(latestBackup.created_at)}` : 'Yok', inline: true },
      { name: 'Honeypot / Anti-Nuke', value: `${settings.honeypot_channel_id ? `<#${settings.honeypot_channel_id}>` : 'Kapalı'} • ${settings.antinuke_threshold}/${settings.antinuke_window_sec}sn`, inline: true },
      { name: 'Panic / Dry-Run', value: `${settings.panic_active ? '🚨 AKTİF' : 'Kapalı'} • ${settings.dry_run ? '⚠️ Açık' : 'Kapalı'}`, inline: true },
      { name: 'En Çok Tetiklenen Modüller', value: moduleSummary, inline: false },
      { name: 'En Sık İşlem Görenler', value: execSummary, inline: true },
      { name: 'En Riskli Kullanıcılar', value: riskSummary, inline: true },
    ],
  });
}

module.exports = {
  RISK_WEIGHTS,
  RISK_THRESHOLDS,
  normalizeForFilter,
  getRiskBadge,
  getAutoEscalationAction,
  recordRiskEvent,
  recordDestructiveAction,
  initInviteCache,
  cacheInviteCreate,
  cacheInviteDelete,
  detectUsedInvite,
  buildIncidentActionRow,
  buildDailyDigestEmbed,
};
