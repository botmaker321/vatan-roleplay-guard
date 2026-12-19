const { AuditLogEvent, ChannelType, PermissionFlagsBits, OverwriteType } = require('discord.js');
const {
  COLORS,
  ActionLock,
  isOwner,
  sleep,
  findAuditExecutor,
  sendLog,
  checkWhitelist,
  createEmbed,
  hasDangerousPermissions,
  getAddedDangerousPermissions,
  isDiscordInvite,
  countUrls,
  isScamText,
  formatError,
} = require('./utils');
const {
  isGuildRestoring,
  scheduleDeltaBackup,
  restoreSingleChannelSnapshot,
  restoreSingleRoleSnapshot,
} = require('./backup');
const {
  normalizeForFilter,
  getRiskBadge,
  recordRiskEvent,
  recordDestructiveAction,
  cacheInviteCreate,
  cacheInviteDelete,
  detectUsedInvite,
  buildIncidentActionRow,
} = require('./security');

const actionLock = new ActionLock();
const joinLogMap = new Map();
const spamMap = new Map();
const botBannedIds = new Set();

const CRITICAL_MODULES = new Set([
  'VANITY_UPDATE',
  'SELF_GUARD',
  'ROLE_DELETE',
  'CHANNEL_DELETE',
  'ROLE_PERMISSION',
  'BOT_ADD',
  'PRUNE',
  'BAN',
  'WEBHOOK',
  'GUILD_UPDATE',
]);

async function jailMember(guild, db, member, reason, expiresAt = null) {
  const settings = db.getSettings(guild.id);
  const jailRoleId = settings.jail_role_id;
  if (!jailRoleId || !guild.roles.cache.has(jailRoleId)) {
    return { ok: false, text: 'Karantina rolü ayarlı değil (/kurulum çalıştırın).' };
  }
  const botMember = guild.members.me;
  if (!botMember || member.roles.highest.position >= botMember.roles.highest.position) {
    return { ok: false, text: 'Botun rolü hedef kullanıcının rolünden yüksek değil.' };
  }
  const savedRoles = member.roles.cache
    .filter((r) => r.id !== guild.id && !r.managed && r.id !== jailRoleId)
    .map((r) => r.id);
  db.setJail(guild.id, member.id, savedRoles, reason, expiresAt);

  const manageableRoles = member.roles.cache
    .filter((r) => r.id !== guild.id && !r.managed && r.position < botMember.roles.highest.position && r.id !== jailRoleId)
    .map((r) => r.id);

  for (const rid of manageableRoles) {
    await member.roles.remove(rid, reason).catch(() => {});
  }
  await member.roles.add(jailRoleId, reason).catch(() => {});
  return { ok: true, text: `JAIL (${savedRoles.length} rol kaydedildi)` };
}

async function restoreMemberRoles(guild, db, member, reason = 'Yetkili tarafından rol iadesi') {
  const jailRecord = db.getJail(guild.id, member.id);
  const settings = db.getSettings(guild.id);
  if (settings.jail_role_id && member.roles.cache.has(settings.jail_role_id)) {
    await member.roles.remove(settings.jail_role_id, reason).catch(() => {});
  }
  if (!jailRecord) {
    return { ok: false, restored: 0, text: 'Bu üye için kayıtlı rol verisi bulunamadı.' };
  }
  const botMember = guild.members.me;
  const botPos = botMember ? botMember.roles.highest.position : 999;
  const toAdd = jailRecord.savedRoles.filter((rid) => {
    const r = guild.roles.cache.get(rid);
    return r && !r.managed && r.id !== guild.id && r.position < botPos && !member.roles.cache.has(rid);
  });
  let restored = 0;
  for (const rid of toAdd) {
    try {
      await member.roles.add(rid, reason);
      restored++;
    } catch {
      // Rol verilemedi.
    }
  }
  db.deleteJail(guild.id, member.id);
  return { ok: true, restored, text: `${restored} rol geri verildi.` };
}

async function punishExecutor(guild, db, executorId, moduleName, punishment, reason) {
  if (!executorId || isOwner(executorId) || executorId === guild.ownerId || executorId === guild.client.user?.id) {
    return 'Muaf (Yetkili/Owner)';
  }
  if (punishment === 'LOG_ONLY') {
    return 'LOG_ONLY (Sadece kayıt alındı)';
  }

  const member =
    guild.members.cache.get(executorId) ||
    (await guild.members.fetch(executorId).catch(() => null));
  const botMember = guild.members.me;

  if (member && botMember && member.roles.highest.position >= botMember.roles.highest.position) {
    return `Ceza başarısız (Hiyerarşi: hedef rolü bot rolüne eşit/yüksek)`;
  }

  try {
    if (punishment === 'BAN') {
      botBannedIds.add(executorId);
      setTimeout(() => botBannedIds.delete(executorId), 15000);
      await guild.members.ban(executorId, { reason: `[Vatan Guard - ${moduleName}] ${reason}` });
      return 'BAN';
    }
    if (!member) {
      return 'Üye sunucuda bulunamadı';
    }
    if (punishment === 'KICK') {
      await member.kick(`[Vatan Guard - ${moduleName}] ${reason}`);
      return 'KICK';
    }
    if (punishment === 'TIMEOUT') {
      await member.timeout(60 * 60 * 1000, `[Vatan Guard - ${moduleName}] ${reason}`);
      return 'TIMEOUT (1 saat)';
    }
    if (punishment === 'JAIL') {
      const res = await jailMember(guild, db, member, `[Vatan Guard - ${moduleName}] ${reason}`);
      return res.text;
    }
    if (punishment === 'REMOVE_ROLES') {
      const removable = member.roles.cache
        .filter((r) => r.id !== guild.id && !r.managed && r.position < (botMember?.roles.highest.position || 999));
      const savedIds = removable.map((r) => r.id);
      if (savedIds.length > 0) {
        db.setJail(guild.id, member.id, savedIds, `STRIP [${moduleName}]: ${reason}`);
        await member.roles.remove(savedIds, `[Vatan Guard - ${moduleName}] ${reason}`).catch(() => {});
      }
      return `REMOVE_ROLES (${savedIds.length} rol söküldü)`;
    }
    return 'LOG_ONLY';
  } catch (err) {
    return `Ceza hatası: ${formatError(err)}`;
  }
}

async function processGuardViolation({ guild, db, executorId, targetId, moduleName, details, revertFn, forceCritical = false, overridePunishment = null }) {
  const settings = db.getSettings(guild.id);
  const modCfg = db.getModuleConfig(guild.id, moduleName);
  if (!modCfg.enabled) return false;
  if (executorId === guild.client.user?.id) return false;
  if (isOwner(executorId)) return false;

  const isDryRun = settings.dry_run;
  const isDestructive = CRITICAL_MODULES.has(moduleName);

  // Anti-Nuke Global Surge Kalkanı (whitelist olsa bile kısa sürede aşırı yıkıcı işlem engeli)
  let surgeTriggered = null;
  if (executorId && isDestructive && !isDryRun) {
    const surge = recordDestructiveAction(db, guild.id, executorId, moduleName);
    if (surge.triggered) {
      surgeTriggered = surge;
    }
  }

  const wl = executorId
    ? await checkWhitelist(db, guild, executorId, moduleName, { consumeQuota: !isDryRun })
    : { allowed: false, reason: 'UNKNOWN_EXECUTOR' };

  if (wl.allowed && !surgeTriggered) {
    return false;
  }

  const quotaBreached = wl.reason === 'QUOTA_EXCEEDED';
  const critical = forceCritical || CRITICAL_MODULES.has(moduleName) || quotaBreached || Boolean(surgeTriggered);
  const chosenPunishment = surgeTriggered ? 'BAN' : overridePunishment || modCfg.punishment;

  let revertStatus = 'Uygulanmadı';
  let punishStatus = 'Uygulanmadı';
  let riskInfo = null;

  if (isDryRun) {
    revertStatus = '[DRY-RUN] Geri alma atlandı';
    punishStatus = `[DRY-RUN] Planlanan ceza: ${chosenPunishment}`;
  } else {
    if (typeof revertFn === 'function') {
      try {
        revertStatus = (await revertFn()) || 'Geri alındı';
      } catch (err) {
        revertStatus = `Geri alma hatası: ${formatError(err)}`;
      }
    }
    punishStatus = await punishExecutor(
      guild,
      db,
      executorId,
      moduleName,
      chosenPunishment,
      surgeTriggered
        ? `Anti-Nuke Surge (${surgeTriggered.count} yıkıcı işlem / ${surgeTriggered.windowSec}sn)`
        : quotaBreached
          ? `Whitelist kota aşımı (${wl.used}/${wl.limit})`
          : details
    );
    if (executorId) {
      riskInfo = recordRiskEvent(
        db,
        guild.id,
        executorId,
        surgeTriggered ? 'ANTINUKE_SURGE' : quotaBreached ? 'QUOTA_BREACH' : 'GUARD_VIOLATION',
        `${moduleName}: ${details}`
      );
    }
    if (surgeTriggered && !settings.panic_active) {
      await activatePanic(
        guild,
        db,
        'SYSTEM',
        `Anti-Nuke Surge Algılandı (<@${executorId}>): ${surgeTriggered.count} işlem / ${surgeTriggered.windowSec}sn (${surgeTriggered.modules.join(', ')})`
      );
    }
  }

  const surgeText = surgeTriggered
    ? ` | ANTI-NUKE SURGE (${surgeTriggered.count} işlem/${surgeTriggered.windowSec}sn: ${surgeTriggered.modules.join(', ')})`
    : '';
  const fullDetails = `${details}${quotaBreached ? ` | KOTA AŞILDI (${wl.used}/${wl.limit} - ${wl.windowSec}sn)` : ''}${surgeText} | Geri alma: ${revertStatus}`;
  db.logIncident(guild.id, moduleName, executorId, targetId, punishStatus, fullDetails);

  const detailLines = [details];
  if (quotaBreached) detailLines.push(`⚠️ **Whitelist Kotası Aşıldı:** ${wl.used}/${wl.limit} (${wl.windowSec}sn)`);
  if (surgeTriggered) detailLines.push(`🚨 **ANTI-NUKE SURGE:** ${surgeTriggered.count} yıkıcı işlem/${surgeTriggered.windowSec}sn — Panic başlatıldı!`);
  if (riskInfo) detailLines.push(`📈 **Risk Skoru:** ${riskInfo.score} puan (${getRiskBadge(riskInfo.score)})`);

  const embed = createEmbed({
    title: `${isDryRun ? '[TEST/DRY-RUN] ' : ''}${surgeTriggered ? '☢️ ANTI-NUKE SURGE' : critical ? '🚨 KRİTİK GUARD ALARMI' : '🛡️ Guard Müdahalesi'} • ${moduleName}`,
    color: critical ? COLORS.CRITICAL : COLORS.GUARD,
    fields: [
      { name: 'Yapan (Executor)', value: executorId ? `<@${executorId}> (\`${executorId}\`)` : 'Tespit edilemedi', inline: true },
      { name: 'Hedef', value: targetId ? `\`${targetId}\`` : '-', inline: true },
      { name: 'Ceza', value: punishStatus, inline: true },
      { name: 'Geri Alma', value: revertStatus, inline: false },
      { name: 'Detay', value: detailLines.join('\n'), inline: false },
    ],
  });

  const actionRow = critical
    ? buildIncidentActionRow(executorId, { includePanic: true, panicActive: db.getSettings(guild.id).panic_active })
    : null;
  await sendLog(guild, db, critical ? 'guard_kritik_id' : 'guard_log_id', embed, {
    critical,
    components: actionRow ? [actionRow] : [],
  });
  return true;
}

async function activatePanic(guild, db, actorId = 'SYSTEM', reason = 'Acil Lockdown başlatıldı') {
  const settings = db.getSettings(guild.id);
  if (settings.panic_active) {
    return { alreadyActive: true, lockedCount: 0 };
  }

  await guild.channels.fetch().catch(() => {});
  const everyoneId = guild.id;
  const protectedLogIds = new Set(
    [
      settings.guard_log_id,
      settings.guard_kritik_id,
      settings.whitelist_log_id,
      settings.blacklist_log_id,
      settings.backup_log_id,
      settings.raid_log_id,
    ].filter(Boolean)
  );

  const snapshot = {};
  let lockedCount = 0;

  for (const [, channel] of guild.channels.cache) {
    if (!channel || channel.isThread() || channel.type === ChannelType.GuildCategory) continue;
    if (protectedLogIds.has(channel.id)) continue;
    const ov = channel.permissionOverwrites.cache.get(everyoneId);
    const getState = (flag) => {
      if (!ov) return 'unset';
      if (ov.allow.has(flag)) return 'allow';
      if (ov.deny.has(flag)) return 'deny';
      return 'unset';
    };
    snapshot[channel.id] = {
      SendMessages: getState(PermissionFlagsBits.SendMessages),
      SendMessagesInThreads: getState(PermissionFlagsBits.SendMessagesInThreads),
      AddReactions: getState(PermissionFlagsBits.AddReactions),
      Connect: getState(PermissionFlagsBits.Connect),
    };
    try {
      await channel.permissionOverwrites.edit(
        everyoneId,
        {
          SendMessages: false,
          SendMessagesInThreads: false,
          AddReactions: false,
          Connect: false,
        },
        `[Vatan Guard PANIC] ${reason}`
      );
      lockedCount++;
      await sleep(180);
    } catch {
      // Kanal kilitlenemedi.
    }
  }

  db.updateSettings(guild.id, {
    panic_active: true,
    panic_snapshot_json: JSON.stringify(snapshot),
  });
  db.logIncident(guild.id, 'PANIC', actorId, guild.id, 'LOCKDOWN_ON', `${lockedCount} kanal kilitlendi. Sebep: ${reason}`);

  const embed = createEmbed({
    title: '🚨 PANIC / LOCKDOWN MODU AKTİF',
    description: `Tüm kanallarda \`@everyone\` yazma, tepki ve ses bağlanma izinleri kapatıldı.`,
    color: COLORS.CRITICAL,
    fields: [
      { name: 'Başlatan', value: actorId === 'SYSTEM' ? 'Otomatik Anti-Raid' : `<@${actorId}>`, inline: true },
      { name: 'Kilitlenen Kanal', value: `${lockedCount}`, inline: true },
      { name: 'Sebep', value: reason, inline: false },
    ],
  });
  await sendLog(guild, db, 'raid_log_id', embed, { critical: true });
  return { alreadyActive: false, lockedCount };
}

async function deactivatePanic(guild, db, actorId = 'SYSTEM') {
  const settings = db.getSettings(guild.id);
  if (!settings.panic_active) {
    return { notActive: true, restoredCount: 0 };
  }

  const snapshot = settings.panicSnapshot || {};
  const everyoneId = guild.id;
  let restoredCount = 0;

  const toVal = (state) => {
    if (state === 'allow') return true;
    if (state === 'deny') return false;
    return null;
  };

  for (const [channelId, perms] of Object.entries(snapshot)) {
    const channel = guild.channels.cache.get(channelId) || (await guild.channels.fetch(channelId).catch(() => null));
    if (!channel) continue;
    try {
      await channel.permissionOverwrites.edit(
        everyoneId,
        {
          SendMessages: toVal(perms.SendMessages),
          SendMessagesInThreads: toVal(perms.SendMessagesInThreads),
          AddReactions: toVal(perms.AddReactions),
          Connect: toVal(perms.Connect),
        },
        '[Vatan Guard] Panic modu kapatıldı — izinler geri yüklendi'
      );
      restoredCount++;
      await sleep(180);
    } catch {
      // Kanal silinmiş olabilir.
    }
  }

  db.updateSettings(guild.id, {
    panic_active: false,
    panic_snapshot_json: null,
  });
  db.logIncident(guild.id, 'PANIC', actorId, guild.id, 'LOCKDOWN_OFF', `${restoredCount} kanal izni geri yüklendi.`);

  const embed = createEmbed({
    title: '✅ Panic / Lockdown Modu Kapatıldı',
    description: 'Kaydedilen kanal izinleri eksiksiz olarak geri yüklendi.',
    color: COLORS.SUCCESS,
    fields: [
      { name: 'Kapatan', value: actorId === 'SYSTEM' ? 'Sistem' : `<@${actorId}>`, inline: true },
      { name: 'Geri Yüklenen Kanal', value: `${restoredCount}`, inline: true },
    ],
  });
  await sendLog(guild, db, 'raid_log_id', embed);
  return { notActive: false, restoredCount };
}

function registerGuards(client, db) {
  // 1. CHANNEL CREATE
  client.on('channelCreate', async (channel) => {
    if (!channel.guild || isGuildRestoring(channel.guild.id)) return;
    await actionLock.runExclusive(`${channel.guild.id}:ch_create:${channel.id}`, async () => {
      const audit = await findAuditExecutor(channel.guild, AuditLogEvent.ChannelCreate, channel.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      if (isOwner(executorId)) {
        scheduleDeltaBackup(channel.guild, db, `Kanal Oluşturma (${channel.name})`);
        return;
      }
      const blocked = await processGuardViolation({
        guild: channel.guild,
        db,
        executorId,
        targetId: channel.id,
        moduleName: 'CHANNEL_CREATE',
        details: `İzinsiz kanal oluşturuldu: #${channel.name}`,
        revertFn: async () => {
          await channel.delete('[Vatan Guard] İzinsiz kanal oluşturma');
          return `Kanal silindi (#${channel.name})`;
        },
      });
      if (!blocked) scheduleDeltaBackup(channel.guild, db, `Kanal Oluşturma (${channel.name})`);
    });
  });

  // 2. CHANNEL DELETE
  client.on('channelDelete', async (channel) => {
    if (!channel.guild || isGuildRestoring(channel.guild.id)) return;
    await actionLock.runExclusive(`${channel.guild.id}:ch_delete:${channel.id}`, async () => {
      const audit = await findAuditExecutor(channel.guild, AuditLogEvent.ChannelDelete, channel.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      if (isOwner(executorId)) {
        scheduleDeltaBackup(channel.guild, db, `Kanal Silme (${channel.name})`);
        return;
      }
      const settings = db.getSettings(channel.guild.id);
      const protectedIds = new Set(
        [
          settings.guard_log_id,
          settings.guard_kritik_id,
          settings.whitelist_log_id,
          settings.blacklist_log_id,
          settings.backup_log_id,
          settings.raid_log_id,
          settings.honeypot_channel_id,
        ].filter(Boolean)
      );
      const isProtected = protectedIds.has(channel.id);

      const blocked = await processGuardViolation({
        guild: channel.guild,
        db,
        executorId,
        targetId: channel.id,
        moduleName: isProtected ? 'SELF_GUARD' : 'CHANNEL_DELETE',
        details: `${isProtected ? 'Korunan Guard/Tuzak kanalı' : 'Kanal'} silindi: #${channel.name}`,
        forceCritical: isProtected,
        revertFn: async () => {
          const latest = db.getLatestBackup(channel.guild.id);
          const snapCh = latest?.channels.find((c) => c.id === channel.id || (c.name === channel.name && c.type === channel.type));
          if (snapCh) {
            const roleIdMap = new Map();
            const catIdMap = new Map();
            const restored = await restoreSingleChannelSnapshot(channel.guild, snapCh, roleIdMap, catIdMap);
            return `Snapshot #${latest.id} üzerinden yeniden oluşturuldu (<#${restored.id}>)`;
          }
          const created = await channel.guild.channels.create({
            name: channel.name,
            type: channel.type,
            parent: channel.parentId || null,
            position: channel.rawPosition ?? 0,
            topic: channel.topic || undefined,
            rateLimitPerUser: channel.rateLimitPerUser ?? 0,
            reason: '[Vatan Guard] Silinen kanal kurtarıldı',
          });
          return `Temel bilgilerle yeniden oluşturuldu (<#${created.id}>)`;
        },
      });
      if (!blocked) scheduleDeltaBackup(channel.guild, db, `Kanal Silme (${channel.name})`);
    });
  });

  // 3. CHANNEL UPDATE
  client.on('channelUpdate', async (oldCh, newCh) => {
    if (!newCh.guild || isGuildRestoring(newCh.guild.id)) return;
    if (oldCh.isThread() || newCh.isThread()) return;

    const changed =
      oldCh.name !== newCh.name ||
      oldCh.topic !== newCh.topic ||
      oldCh.parentId !== newCh.parentId ||
      oldCh.rateLimitPerUser !== newCh.rateLimitPerUser ||
      oldCh.nsfw !== newCh.nsfw;

    const oldOv = oldCh.permissionOverwrites?.cache.map((o) => `${o.id}:${o.type}:${o.allow.bitfield}:${o.deny.bitfield}`).sort().join('|') || '';
    const newOv = newCh.permissionOverwrites?.cache.map((o) => `${o.id}:${o.type}:${o.allow.bitfield}:${o.deny.bitfield}`).sort().join('|') || '';
    const ovChanged = oldOv !== newOv;

    if (!changed && !ovChanged) return;

    await actionLock.runExclusive(`${newCh.guild.id}:ch_update:${newCh.id}`, async () => {
      const audit = await findAuditExecutor(newCh.guild, AuditLogEvent.ChannelUpdate, newCh.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      if (isOwner(executorId)) {
        scheduleDeltaBackup(newCh.guild, db, `Kanal Güncelleme (${newCh.name})`);
        return;
      }

      const settings = db.getSettings(newCh.guild.id);
      if (settings.panic_active && ovChanged) return;

      // Kanal bazlı yetki yükseltme (Permission Escalation) tespiti
      let escalatedPerms = [];
      if (ovChanged && newCh.permissionOverwrites?.cache) {
        for (const [, newOv] of newCh.permissionOverwrites.cache) {
          const oldOv = oldCh.permissionOverwrites?.cache.get(newOv.id);
          const added = getAddedDangerousPermissions(oldOv?.allow?.bitfield || 0n, newOv.allow.bitfield);
          if (added.length > 0) {
            escalatedPerms.push(`${newOv.id === newCh.guild.id ? '@everyone' : newOv.id}: ${added.join(', ')}`);
          }
        }
      }

      const blocked = await processGuardViolation({
        guild: newCh.guild,
        db,
        executorId,
        targetId: newCh.id,
        moduleName: escalatedPerms.length > 0 ? 'ROLE_PERMISSION' : 'CHANNEL_UPDATE',
        forceCritical: escalatedPerms.length > 0,
        details: `Kanal değiştirildi: #${oldCh.name} → #${newCh.name}${ovChanged ? ' (izinler değişti)' : ''}${
          escalatedPerms.length > 0 ? `\n⚠️ Kanal Yetki Yükseltme: ${escalatedPerms.join(' | ')}` : ''
        }`,
        revertFn: async () => {
          const payload = {
            name: oldCh.name,
            reason: '[Vatan Guard] İzinsiz kanal güncellemesi geri alındı',
          };
          if (oldCh.type !== ChannelType.GuildCategory) payload.parent = oldCh.parentId || null;
          if ('topic' in oldCh) payload.topic = oldCh.topic || '';
          if ('rateLimitPerUser' in oldCh) payload.rateLimitPerUser = oldCh.rateLimitPerUser ?? 0;
          if ('nsfw' in oldCh) payload.nsfw = Boolean(oldCh.nsfw);
          await newCh.edit(payload);
          if (ovChanged && oldCh.permissionOverwrites?.cache) {
            const restoredOvs = oldCh.permissionOverwrites.cache.map((o) => ({
              id: o.id,
              type: o.type,
              allow: o.allow.bitfield,
              deny: o.deny.bitfield,
            }));
            await newCh.permissionOverwrites.set(restoredOvs, '[Vatan Guard] Kanal izinleri geri alındı');
          }
          return 'Kanal ayarları ve izinleri geri alındı';
        },
      });
      if (!blocked) scheduleDeltaBackup(newCh.guild, db, `Kanal Güncelleme (${newCh.name})`);
    });
  });

  // 4. ROLE CREATE
  client.on('roleCreate', async (role) => {
    if (!role.guild || isGuildRestoring(role.guild.id)) return;
    await actionLock.runExclusive(`${role.guild.id}:role_create:${role.id}`, async () => {
      const audit = await findAuditExecutor(role.guild, AuditLogEvent.RoleCreate, role.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      if (isOwner(executorId)) {
        scheduleDeltaBackup(role.guild, db, `Rol Oluşturma (${role.name})`);
        return;
      }
      const blocked = await processGuardViolation({
        guild: role.guild,
        db,
        executorId,
        targetId: role.id,
        moduleName: 'ROLE_CREATE',
        details: `İzinsiz rol oluşturuldu: ${role.name}`,
        revertFn: async () => {
          await role.delete('[Vatan Guard] İzinsiz rol oluşturma');
          return `Rol silindi (${role.name})`;
        },
      });
      if (!blocked) scheduleDeltaBackup(role.guild, db, `Rol Oluşturma (${role.name})`);
    });
  });

  // 5. ROLE DELETE
  client.on('roleDelete', async (role) => {
    if (!role.guild || isGuildRestoring(role.guild.id)) return;
    await actionLock.runExclusive(`${role.guild.id}:role_delete:${role.id}`, async () => {
      const audit = await findAuditExecutor(role.guild, AuditLogEvent.RoleDelete, role.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      if (isOwner(executorId)) {
        scheduleDeltaBackup(role.guild, db, `Rol Silme (${role.name})`);
        return;
      }

      const isBotRole = role.managed && role.tags?.botId === client.user.id;
      const blocked = await processGuardViolation({
        guild: role.guild,
        db,
        executorId,
        targetId: role.id,
        moduleName: isBotRole ? 'SELF_GUARD' : 'ROLE_DELETE',
        details: `Rol silindi: ${role.name} (\`${role.id}\`)`,
        forceCritical: true,
        revertFn: async () => {
          const latest = db.getLatestBackup(role.guild.id);
          const snapRole = latest?.roles.find((r) => r.id === role.id || r.name === role.name);
          const restored = snapRole
            ? await restoreSingleRoleSnapshot(role.guild, snapRole)
            : await role.guild.roles.create({
                name: role.name,
                color: role.color,
                hoist: role.hoist,
                mentionable: role.mentionable,
                permissions: role.permissions.bitfield,
                reason: '[Vatan Guard] Silinen rol geri oluşturuldu',
              });

          let reassigned = 0;
          if (restored && latest?.memberRoles) {
            await role.guild.members.fetch().catch(() => {});
            for (const [mId, rIds] of Object.entries(latest.memberRoles)) {
              if (!rIds.includes(role.id)) continue;
              const m = role.guild.members.cache.get(mId);
              if (!m) continue;
              try {
                await m.roles.add(restored.id, '[Vatan Guard] Silinen rol üyelere geri dağıtıldı');
                reassigned++;
                await sleep(220);
              } catch {
                // Üye atlanmış.
              }
            }
          }
          return `Rol yeniden oluşturuldu (${restored?.name}) ve ${reassigned} üyeye geri dağıtıldı`;
        },
      });
      if (!blocked) scheduleDeltaBackup(role.guild, db, `Rol Silme (${role.name})`);
    });
  });

  // 6. ROLE UPDATE + PERMISSION ESCALATION + SELF-GUARD
  client.on('roleUpdate', async (oldRole, newRole) => {
    if (!newRole.guild || isGuildRestoring(newRole.guild.id)) return;
    const permChanged = oldRole.permissions.bitfield !== newRole.permissions.bitfield;
    const metaChanged =
      oldRole.name !== newRole.name ||
      oldRole.color !== newRole.color ||
      oldRole.hoist !== newRole.hoist ||
      oldRole.mentionable !== newRole.mentionable;
    const posChanged = oldRole.position !== newRole.position;

    if (!permChanged && !metaChanged && !posChanged) return;

    await actionLock.runExclusive(`${newRole.guild.id}:role_update:${newRole.id}`, async () => {
      const audit = await findAuditExecutor(newRole.guild, AuditLogEvent.RoleUpdate, newRole.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      if (isOwner(executorId)) {
        scheduleDeltaBackup(newRole.guild, db, `Rol Güncelleme (${newRole.name})`);
        return;
      }

      const addedDanger = permChanged ? getAddedDangerousPermissions(oldRole.permissions.bitfield, newRole.permissions.bitfield) : [];
      const isBotRole = newRole.managed && newRole.tags?.botId === client.user.id;
      const botMember = newRole.guild.members.me;
      const touchesBot = isBotRole || (botMember && botMember.roles.cache.has(newRole.id) && addedDanger.length === 0 && permChanged);

      const moduleName = touchesBot ? 'SELF_GUARD' : addedDanger.length > 0 ? 'ROLE_PERMISSION' : 'ROLE_UPDATE';
      const detailParts = [];
      if (addedDanger.length > 0) detailParts.push(`Tehlikeli izin eklendi: ${addedDanger.join(', ')}`);
      if (oldRole.name !== newRole.name) detailParts.push(`İsim: ${oldRole.name} → ${newRole.name}`);
      if (oldRole.color !== newRole.color) detailParts.push('Renk değişti');
      if (oldRole.hoist !== newRole.hoist) detailParts.push('Hoist değişti');
      if (oldRole.mentionable !== newRole.mentionable) detailParts.push('Etiketlenebilirlik değişti');
      if (posChanged) detailParts.push(`Pozisyon: ${oldRole.position} → ${newRole.position}`);

      const blocked = await processGuardViolation({
        guild: newRole.guild,
        db,
        executorId,
        targetId: newRole.id,
        moduleName,
        details: `Rol güncellendi (${newRole.name}): ${detailParts.join(' | ')}`,
        forceCritical: touchesBot || addedDanger.length > 0,
        revertFn: async () => {
          await newRole.edit({
            name: oldRole.name,
            color: oldRole.color,
            hoist: oldRole.hoist,
            mentionable: oldRole.mentionable,
            permissions: oldRole.permissions.bitfield,
            reason: '[Vatan Guard] İzinsiz rol güncellemesi geri alındı',
          });
          if (posChanged) {
            await newRole.setPosition(oldRole.position).catch(() => {});
          }
          return 'Rol özellikleri ve izinleri geri alındı';
        },
      });
      if (!blocked) scheduleDeltaBackup(newRole.guild, db, `Rol Güncelleme (${newRole.name})`);
    });
  });

  // 7. GUILD UPDATE + VANITY URL GUARD
  client.on('guildUpdate', async (oldGuild, newGuild) => {
    if (isGuildRestoring(newGuild.id)) return;
    const vanityChanged = oldGuild.vanityURLCode !== newGuild.vanityURLCode;
    const generalChanged =
      oldGuild.name !== newGuild.name ||
      oldGuild.icon !== newGuild.icon ||
      oldGuild.banner !== newGuild.banner ||
      oldGuild.verificationLevel !== newGuild.verificationLevel ||
      oldGuild.afkChannelId !== newGuild.afkChannelId ||
      oldGuild.systemChannelId !== newGuild.systemChannelId ||
      oldGuild.rulesChannelId !== newGuild.rulesChannelId;

    if (!vanityChanged && !generalChanged) return;

    await actionLock.runExclusive(`${newGuild.id}:guild_update`, async () => {
      const audit = await findAuditExecutor(newGuild, AuditLogEvent.GuildUpdate, null);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;

      const settings = db.getSettings(newGuild.id);
      const savedVanity = settings.vanity_url || oldGuild.vanityURLCode;

      if (vanityChanged) {
        await processGuardViolation({
          guild: newGuild,
          db,
          executorId,
          targetId: newGuild.id,
          moduleName: 'VANITY_UPDATE',
          details: `Özel URL (Vanity URL) değiştirildi! \`${savedVanity || 'yok'}\` → \`${newGuild.vanityURLCode || 'yok'}\``,
          forceCritical: true,
          overridePunishment: 'BAN',
          revertFn: async () => {
            if (!savedVanity) return 'Önceki Vanity URL kayıtlı değil';
            try {
              await client.rest.patch(`/guilds/${newGuild.id}/vanity-url`, {
                body: { code: savedVanity },
              });
              return `Vanity URL eski haline döndürüldü: \`${savedVanity}\``;
            } catch (err) {
              return `Vanity URL döndürülemedi: ${formatError(err)}`;
            }
          },
        });
        return;
      }

      await processGuardViolation({
        guild: newGuild,
        db,
        executorId,
        targetId: newGuild.id,
        moduleName: 'GUILD_UPDATE',
        details: `Sunucu ayarları değiştirildi: ${oldGuild.name} → ${newGuild.name}`,
        forceCritical: true,
        revertFn: async () => {
          const payload = {
            name: oldGuild.name,
            verificationLevel: oldGuild.verificationLevel,
            afkChannel: oldGuild.afkChannelId || null,
            afkTimeout: oldGuild.afkTimeout,
            systemChannel: oldGuild.systemChannelId || null,
            rulesChannel: oldGuild.rulesChannelId || null,
            reason: '[Vatan Guard] İzinsiz sunucu güncellemesi geri alındı',
          };
          if (oldGuild.icon !== newGuild.icon) {
            payload.icon = oldGuild.iconURL({ extension: 'png', size: 1024 }) || null;
          }
          if (oldGuild.banner !== newGuild.banner) {
            payload.banner = oldGuild.bannerURL({ extension: 'png', size: 1024 }) || null;
          }
          await newGuild.edit(payload);
          return 'Sunucu ayarları geri alındı';
        },
      });
    });
  });

  // 8. ANTI-BAN
  client.on('guildBanAdd', async (ban) => {
    if (botBannedIds.has(ban.user.id)) return;
    await actionLock.runExclusive(`${ban.guild.id}:ban:${ban.user.id}`, async () => {
      const audit = await findAuditExecutor(ban.guild, AuditLogEvent.MemberBanAdd, ban.user.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;

      const settings = db.getSettings(ban.guild.id);
      await processGuardViolation({
        guild: ban.guild,
        db,
        executorId,
        targetId: ban.user.id,
        moduleName: 'BAN',
        details: `İzinsiz yasaklama (Ban): ${ban.user.tag} (\`${ban.user.id}\`)`,
        forceCritical: true,
        revertFn: async () => {
          if (settings.auto_unban) {
            await ban.guild.members.unban(ban.user.id, '[Vatan Guard] İzinsiz ban geri alındı');
            return `${ban.user.tag} banı kaldırıldı (auto_unban aktif)`;
          }
          return 'auto_unban kapalı';
        },
      });
    });
  });

  // 9. ANTI-KICK & ANTI-PRUNE & SELF-GUARD
  client.on('guildMemberRemove', async (member) => {
    if (!member.guild) return;
    const isSelf = member.id === client.user.id;
    const kickAudit = await findAuditExecutor(member.guild, AuditLogEvent.MemberKick, member.id, { retries: 2, windowMs: 3500 });
    if (kickAudit?.executor?.id && kickAudit.executor.id !== client.user.id) {
      await processGuardViolation({
        guild: member.guild,
        db,
        executorId: kickAudit.executor.id,
        targetId: member.id,
        moduleName: isSelf ? 'SELF_GUARD' : 'KICK',
        details: `İzinsiz atma (Kick): ${member.user?.tag || member.id}`,
        forceCritical: isSelf,
      });
      return;
    }

    const pruneAudit = await findAuditExecutor(member.guild, AuditLogEvent.MemberPrune, null, { retries: 1, windowMs: 4000 });
    if (pruneAudit?.executor?.id && pruneAudit.executor.id !== client.user.id) {
      await actionLock.runExclusive(`${member.guild.id}:prune:${pruneAudit.entry.id}`, async () => {
        await processGuardViolation({
          guild: member.guild,
          db,
          executorId: pruneAudit.executor.id,
          targetId: member.guild.id,
          moduleName: 'PRUNE',
          details: 'İzinsiz toplu üye temizleme (Prune) tespit edildi!',
          forceCritical: true,
        });
      });
    }
  });

  // 10. MEMBER UPDATE (TIMEOUT + MEMBER_ROLE + SELF-GUARD)
  client.on('guildMemberUpdate', async (oldMember, newMember) => {
    if (!newMember.guild || isGuildRestoring(newMember.guild.id)) return;

    const timeoutAdded =
      !oldMember.communicationDisabledUntilTimestamp &&
      newMember.communicationDisabledUntilTimestamp &&
      newMember.communicationDisabledUntilTimestamp > Date.now();

    const addedRoles = newMember.roles.cache.filter((r) => !oldMember.roles.cache.has(r.id));
    const removedRoles = oldMember.roles.cache.filter((r) => !newMember.roles.cache.has(r.id));
    const rolesChanged = addedRoles.size > 0 || removedRoles.size > 0;
    const isSelf = newMember.id === client.user.id;

    if (!timeoutAdded && !rolesChanged) return;

    if (timeoutAdded) {
      await actionLock.runExclusive(`${newMember.guild.id}:timeout:${newMember.id}`, async () => {
        const audit = await findAuditExecutor(newMember.guild, AuditLogEvent.MemberUpdate, newMember.id);
        const executorId = audit?.executor?.id;
        if (!executorId || executorId === client.user.id) return;
        await processGuardViolation({
          guild: newMember.guild,
          db,
          executorId,
          targetId: newMember.id,
          moduleName: isSelf ? 'SELF_GUARD' : 'TIMEOUT',
          details: `İzinsiz timeout uygulandı: ${newMember.user.tag}`,
          forceCritical: isSelf,
          revertFn: async () => {
            await newMember.timeout(null, '[Vatan Guard] İzinsiz timeout kaldırıldı');
            return 'Timeout kaldırıldı';
          },
        });
      });
    }

    if (rolesChanged) {
      await actionLock.runExclusive(`${newMember.guild.id}:mrole:${newMember.id}`, async () => {
        const audit = await findAuditExecutor(newMember.guild, AuditLogEvent.MemberRoleUpdate, newMember.id);
        const executorId = audit?.executor?.id;
        if (!executorId || executorId === client.user.id) return;

        const hasDangerousChange =
          addedRoles.some((r) => hasDangerousPermissions(r.permissions.bitfield)) ||
          removedRoles.some((r) => hasDangerousPermissions(r.permissions.bitfield));

        if (!hasDangerousChange && !isSelf) return;

        const modName = isSelf ? 'SELF_GUARD' : addedRoles.size > 0 && hasDangerousChange ? 'ROLE_PERMISSION' : 'MEMBER_ROLE';
        const addedNames = addedRoles.map((r) => `+${r.name}`).join(', ');
        const removedNames = removedRoles.map((r) => `-${r.name}`).join(', ');

        await processGuardViolation({
          guild: newMember.guild,
          db,
          executorId,
          targetId: newMember.id,
          moduleName: modName,
          details: `Üye tehlikeli rol değişikliği (${newMember.user.tag}): ${[addedNames, removedNames].filter(Boolean).join(' ')}`,
          forceCritical: isSelf || hasDangerousChange,
          revertFn: async () => {
            for (const [rid] of addedRoles) {
              await newMember.roles.remove(rid, '[Vatan Guard] İzinsiz rol verme geri alındı').catch(() => {});
            }
            for (const [rid] of removedRoles) {
              await newMember.roles.add(rid, '[Vatan Guard] İzinsiz rol alma geri alındı').catch(() => {});
            }
            return 'Üye rolleri eski haline getirildi';
          },
        });
      });
    }
  });

  // 11. GUILD MEMBER ADD (BLACKLIST + ANTI-BOT + JAIL ANTI-BYPASS + ANTI-RAID + ALT-ACCOUNT)
  client.on('guildMemberAdd', async (member) => {
    const guild = member.guild;
    const settings = db.getSettings(guild.id);

    // Invite Tracker: girişte kullanılan daveti yakala
    const usedInvite = settings.invite_tracker && !member.user.bot ? await detectUsedInvite(guild) : null;
    const inviteText = usedInvite
      ? `\`${usedInvite.code}\` (Davet eden: ${usedInvite.inviterId ? `<@${usedInvite.inviterId}>` : 'Bilinmiyor'})`
      : 'Tespit edilemedi';

    // A) Blacklist kontrolü (USER / BOT)
    const blType = member.user.bot ? 'BOT' : 'USER';
    const blRecord =
      db.findBlacklist(guild.id, member.id, blType) ||
      db.findBlacklist(guild.id, member.id, member.user.bot ? 'USER' : 'BOT');

    if (blRecord) {
      botBannedIds.add(member.id);
      setTimeout(() => botBannedIds.delete(member.id), 15000);
      await member.ban({ reason: `[Vatan Blacklist #${blRecord.id}] ${blRecord.reason}` }).catch(() => {});
      db.logIncident(guild.id, 'BLACKLIST', member.id, member.id, 'BAN', `Kara listedeki ${blType} giriş yaptı: ${blRecord.reason} | Davet: ${usedInvite?.code || '-'}`);
      const blEmbed = createEmbed({
        title: `⛔ Kara Liste Engellendi (${blType})`,
        color: COLORS.BLACKLIST,
        fields: [
          { name: 'Kullanıcı', value: `${member.user.tag} (\`${member.id}\`)`, inline: true },
          { name: 'Önem', value: blRecord.severity, inline: true },
          { name: 'Kullanılan Davet', value: inviteText, inline: true },
          { name: 'Sebep', value: blRecord.reason, inline: false },
        ],
      });
      await sendLog(guild, db, 'blacklist_log_id', blEmbed, { critical: blRecord.severity === 'CRITICAL' });
      return;
    }

    // B) Anti-Bot
    if (member.user.bot) {
      const botMod = db.getModuleConfig(guild.id, 'BOT_ADD');
      if (botMod.enabled) {
        const audit = await findAuditExecutor(guild, AuditLogEvent.BotAdd, member.id);
        const executorId = audit?.executor?.id;
        if (executorId && !isOwner(executorId) && executorId !== client.user.id) {
          const wl = await checkWhitelist(db, guild, executorId, 'BOT_ADD', { consumeQuota: !settings.dry_run });
          if (!wl.allowed) {
            if (!settings.dry_run) {
              botBannedIds.add(member.id);
              setTimeout(() => botBannedIds.delete(member.id), 15000);
              await member.ban({ reason: `[Vatan Guard - ANTI-BOT] İzinsiz eklenen bot (ekleyen: ${executorId})` }).catch(() => {});
            }
            await processGuardViolation({
              guild,
              db,
              executorId,
              targetId: member.id,
              moduleName: 'BOT_ADD',
              details: `İzinsiz bot eklendi: ${member.user.tag} (\`${member.id}\`) — Bot yasaklandı.`,
              forceCritical: true,
              overridePunishment: 'BAN',
            });
            return;
          }
        }
      }
    }

    // C) Anti-Bypass (Jail)
    const activeJail = db.getJail(guild.id, member.id);
    if (activeJail && settings.jail_role_id && guild.roles.cache.has(settings.jail_role_id)) {
      await member.roles.add(settings.jail_role_id, '[Vatan Guard] Jail anti-bypass koruması').catch(() => {});
      const jailEmbed = createEmbed({
        title: '🔒 Jail Anti-Bypass Devreye Girdi',
        description: `<@${member.id}> (\`${member.id}\`) karantinadayken çıkıp geri girdi ve tekrar <@&${settings.jail_role_id}> rolü verildi.`,
        color: COLORS.WARN,
      });
      await sendLog(guild, db, 'guard_log_id', jailEmbed);
    }

    // D) Anti-Raid / Join Flood
    const now = Date.now();
    const raidWindowMs = (settings.raid_window_sec || 10) * 1000;
    const joins = (joinLogMap.get(guild.id) || []).filter((j) => now - j.timestamp <= raidWindowMs);
    joins.push({ userId: member.id, timestamp: now });
    joinLogMap.set(guild.id, joins);

    if (joins.length >= (settings.raid_threshold || 8) && !settings.panic_active && !settings.dry_run) {
      await activatePanic(guild, db, 'SYSTEM', `Join Flood Algılandı: ${joins.length} giriş / ${settings.raid_window_sec} saniye`);
    }

    // E) Alt-Account Koruması + Varsayılan Avatar Tespiti + Risk Puanı
    const altMod = db.getModuleConfig(guild.id, 'ALT_ACCOUNT');
    if (altMod.enabled && !member.user.bot) {
      const accountAgeDays = (now - member.user.createdTimestamp) / (24 * 60 * 60 * 1000);
      if (accountAgeDays < (settings.alt_account_days || 7)) {
        const hasDefaultAvatar = !member.user.avatar;
        const riskInfo = recordRiskEvent(
          db,
          guild.id,
          member.id,
          'ALT_ACCOUNT',
          `Yeni hesap (${accountAgeDays.toFixed(1)} gün)${hasDefaultAvatar ? ' • Avatar yok' : ''}`
        );
        let actionResult = 'LOG_ONLY';
        if (!settings.dry_run) {
          if (settings.alt_account_action === 'KICK') {
            await member.kick(`[Vatan Guard] Alt-hesap (${accountAgeDays.toFixed(1)} günlük)`).catch(() => {});
            actionResult = 'KICK';
          } else if (settings.alt_account_action === 'JAIL') {
            const jRes = await jailMember(guild, db, member, `[Vatan Guard] Alt-hesap (${accountAgeDays.toFixed(1)} günlük)`);
            actionResult = jRes.text;
          }
        } else {
          actionResult = `[DRY-RUN] ${settings.alt_account_action}`;
        }
        const altEmbed = createEmbed({
          title: '⚠️ Yeni (Alt) Hesap Girişi',
          color: COLORS.WARN,
          fields: [
            { name: 'Kullanıcı', value: `${member.user.tag} (\`${member.id}\`)`, inline: true },
            { name: 'Hesap Yaşı', value: `${accountAgeDays.toFixed(1)} gün (Sınır: ${settings.alt_account_days} gün)${hasDefaultAvatar ? '\n🖼️ Varsayılan avatar' : ''}`, inline: true },
            { name: 'İşlem', value: actionResult, inline: true },
            { name: 'Kullanılan Davet', value: inviteText, inline: true },
            { name: 'Risk Skoru', value: `${riskInfo.score} puan (${getRiskBadge(riskInfo.score)})`, inline: true },
          ],
        });
        const row = buildIncidentActionRow(member.id);
        await sendLog(guild, db, 'raid_log_id', altEmbed, { components: row ? [row] : [] });
      }
    }
  });

  // 12. WEBHOOK GUARD
  client.on('webhooksUpdate', async (channel) => {
    if (!channel.guild || isGuildRestoring(channel.guild.id)) return;
    await actionLock.runExclusive(`${channel.guild.id}:webhook:${channel.id}`, async () => {
      const createAudit = await findAuditExecutor(channel.guild, AuditLogEvent.WebhookCreate, null, { retries: 2, windowMs: 4000 });
      const updateAudit = !createAudit ? await findAuditExecutor(channel.guild, AuditLogEvent.WebhookUpdate, null, { retries: 1, windowMs: 4000 }) : null;
      const deleteAudit = !createAudit && !updateAudit ? await findAuditExecutor(channel.guild, AuditLogEvent.WebhookDelete, null, { retries: 1, windowMs: 4000 }) : null;
      const audit = createAudit || updateAudit || deleteAudit;
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;

      await processGuardViolation({
        guild: channel.guild,
        db,
        executorId,
        targetId: channel.id,
        moduleName: 'WEBHOOK',
        details: `İzinsiz webhook işlemi tespit edildi: #${channel.name}`,
        forceCritical: true,
        revertFn: async () => {
          if (deleteAudit) return 'Webhook silme olayı kaydedildi';
          const hooks = await channel.fetchWebhooks().catch(() => null);
          if (!hooks) return 'Webhooklar alınamadı';
          let deleted = 0;
          for (const [, hook] of hooks) {
            if (hook.owner?.id === executorId || (audit?.entry?.target?.id && hook.id === audit.entry.target.id)) {
              await hook.delete('[Vatan Guard] İzinsiz webhook silindi').catch(() => {});
              deleted++;
            }
          }
          return `${deleted} izinsiz webhook silindi`;
        },
      });
    });
  });

  // 13. EMOJI & STICKER GUARD
  client.on('emojiCreate', async (emoji) => {
    await actionLock.runExclusive(`${emoji.guild.id}:em_c:${emoji.id}`, async () => {
      const audit = await findAuditExecutor(emoji.guild, AuditLogEvent.EmojiCreate, emoji.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      await processGuardViolation({
        guild: emoji.guild,
        db,
        executorId,
        targetId: emoji.id,
        moduleName: 'EMOJI_STICKER',
        details: `İzinsiz emoji eklendi: :${emoji.name}:`,
        revertFn: async () => {
          await emoji.delete('[Vatan Guard] İzinsiz emoji eklendi');
          return `Emoji silindi (:${emoji.name}:)`;
        },
      });
    });
  });

  client.on('emojiDelete', async (emoji) => {
    await actionLock.runExclusive(`${emoji.guild.id}:em_d:${emoji.id}`, async () => {
      const audit = await findAuditExecutor(emoji.guild, AuditLogEvent.EmojiDelete, emoji.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      await processGuardViolation({
        guild: emoji.guild,
        db,
        executorId,
        targetId: emoji.id,
        moduleName: 'EMOJI_STICKER',
        details: `İzinsiz emoji silindi: :${emoji.name}:`,
        revertFn: async () => {
          await emoji.guild.emojis.create({
            attachment: emoji.imageURL(),
            name: emoji.name,
            reason: '[Vatan Guard] Silinen emoji geri yüklendi',
          });
          return `Emoji geri yüklendi (:${emoji.name}:)`;
        },
      });
    });
  });

  client.on('emojiUpdate', async (oldEmoji, newEmoji) => {
    if (oldEmoji.name === newEmoji.name) return;
    await actionLock.runExclusive(`${newEmoji.guild.id}:em_u:${newEmoji.id}`, async () => {
      const audit = await findAuditExecutor(newEmoji.guild, AuditLogEvent.EmojiUpdate, newEmoji.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      await processGuardViolation({
        guild: newEmoji.guild,
        db,
        executorId,
        targetId: newEmoji.id,
        moduleName: 'EMOJI_STICKER',
        details: `İzinsiz emoji adı değişti: ${oldEmoji.name} → ${newEmoji.name}`,
        revertFn: async () => {
          await newEmoji.edit({ name: oldEmoji.name, reason: '[Vatan Guard] Emoji adı geri alındı' });
          return 'Emoji adı geri alındı';
        },
      });
    });
  });

  client.on('stickerCreate', async (sticker) => {
    if (!sticker.guild) return;
    await actionLock.runExclusive(`${sticker.guild.id}:st_c:${sticker.id}`, async () => {
      const audit = await findAuditExecutor(sticker.guild, AuditLogEvent.StickerCreate, sticker.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      await processGuardViolation({
        guild: sticker.guild,
        db,
        executorId,
        targetId: sticker.id,
        moduleName: 'EMOJI_STICKER',
        details: `İzinsiz sticker eklendi: ${sticker.name}`,
        revertFn: async () => {
          await sticker.delete('[Vatan Guard] İzinsiz sticker silindi');
          return 'Sticker silindi';
        },
      });
    });
  });

  client.on('stickerDelete', async (sticker) => {
    if (!sticker.guild) return;
    await actionLock.runExclusive(`${sticker.guild.id}:st_d:${sticker.id}`, async () => {
      const audit = await findAuditExecutor(sticker.guild, AuditLogEvent.StickerDelete, sticker.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      await processGuardViolation({
        guild: sticker.guild,
        db,
        executorId,
        targetId: sticker.id,
        moduleName: 'EMOJI_STICKER',
        details: `İzinsiz sticker silindi: ${sticker.name}`,
      });
    });
  });

  client.on('stickerUpdate', async (oldSt, newSt) => {
    if (!newSt.guild || (oldSt.name === newSt.name && oldSt.description === newSt.description)) return;
    await actionLock.runExclusive(`${newSt.guild.id}:st_u:${newSt.id}`, async () => {
      const audit = await findAuditExecutor(newSt.guild, AuditLogEvent.StickerUpdate, newSt.id);
      const executorId = audit?.executor?.id;
      if (!executorId || executorId === client.user.id) return;
      await processGuardViolation({
        guild: newSt.guild,
        db,
        executorId,
        targetId: newSt.id,
        moduleName: 'EMOJI_STICKER',
        details: `İzinsiz sticker güncellendi: ${oldSt.name} → ${newSt.name}`,
        revertFn: async () => {
          await newSt.edit({ name: oldSt.name, description: oldSt.description || '' });
          return 'Sticker geri alındı';
        },
      });
    });
  });

  // 14. MESSAGE CREATE (ACİL !panic + BLACKLIST İÇERİK + SPAM / MENTION / INVITE / SCAM / CAPS)
  client.on('messageCreate', async (message) => {
    if (!message.guild || message.author.bot) return;
    const prefix = process.env.PREFIX || '!';
    const content = message.content || '';
    const lower = content.toLowerCase();

    // Acil !panic komutu (Sadece Owner)
    if (lower.startsWith(`${prefix}panic`) && isOwner(message.author.id)) {
      const arg = lower.slice(`${prefix}panic`.length).trim();
      if (arg === 'kapat' || arg === 'off') {
        const res = await deactivatePanic(message.guild, db, message.author.id);
        await message.reply(res.notActive ? 'ℹ️ Panic modu zaten kapalı.' : `✅ Panic modu kapatıldı. **${res.restoredCount}** kanal izni geri yüklendi.`).catch(() => {});
      } else {
        const res = await activatePanic(message.guild, db, message.author.id, `Acil ${prefix}panic komutu`);
        await message.reply(res.alreadyActive ? 'ℹ️ Panic modu zaten aktif.' : `🚨 **PANIC MODU AKTİF!** **${res.lockedCount}** kanal kilitlendi.`).catch(() => {});
      }
      return;
    }

    if (isOwner(message.author.id)) return;

    const settings = db.getSettings(message.guild.id);

    // 0) Honeypot (Tuzak Kanal) Koruması
    if (settings.honeypot_channel_id && message.channel.id === settings.honeypot_channel_id) {
      let actionResult = 'DRY_RUN';
      if (!settings.dry_run) {
        await message.delete().catch(() => {});
        const hpAction = settings.honeypot_action || 'BAN';
        actionResult = await punishExecutor(
          message.guild,
          db,
          message.author.id,
          'HONEYPOT',
          hpAction,
          'Honeypot (tuzak kanal) içine mesaj gönderildi'
        );
      }
      recordRiskEvent(db, message.guild.id, message.author.id, 'HONEYPOT', 'Tuzak kanal ihlali');
      db.logIncident(message.guild.id, 'HONEYPOT', message.author.id, message.channel.id, actionResult, `Tuzak kanal ihlali: ${content.slice(0, 200)}`);
      const hpEmbed = createEmbed({
        title: '🪤 HONEYPOT (TUZAK KANAL) YAKALAMASI',
        color: COLORS.CRITICAL,
        fields: [
          { name: 'Kullanıcı', value: `${message.author.tag} (\`${message.author.id}\`)`, inline: true },
          { name: 'İşlem', value: actionResult, inline: true },
          { name: 'İçerik', value: content.slice(0, 400) || '[Ek / Medya]', inline: false },
        ],
      });
      const row = buildIncidentActionRow(message.author.id, { includePanic: true, panicActive: settings.panic_active });
      await sendLog(message.guild, db, 'raid_log_id', hpEmbed, { critical: true, components: row ? [row] : [] });
      return;
    }

    await inspectMessageContent(message, db, false);
  });

  // 15. MESSAGE UPDATE (Düzenleyerek Filtre Bypass Koruması)
  client.on('messageUpdate', async (oldMsg, newMsg) => {
    try {
      const msg = newMsg.partial ? await newMsg.fetch() : newMsg;
      if (!msg?.guild || !msg.author || msg.author.bot) return;
      if (isOwner(msg.author.id)) return;
      if (oldMsg?.content === msg.content) return;
      await inspectMessageContent(msg, db, true);
    } catch {
      // Mesaj silinmiş veya erişilemez.
    }
  });

  // 16. ANTI-GHOST PING (Silinen Etiketli Mesaj Tespiti)
  client.on('messageDelete', async (message) => {
    if (!message?.guild || !message.author || message.author.bot) return;
    if (isOwner(message.author.id)) return;
    const settings = db.getSettings(message.guild.id);
    if (!settings.ghost_ping_guard) return;
    const ageMs = Date.now() - (message.createdTimestamp || 0);
    if (ageMs > 25000) return;
    const mentionedUsers = message.mentions?.users?.filter((u) => !u.bot && u.id !== message.author.id);
    const hasGhost = (mentionedUsers && mentionedUsers.size > 0) || Boolean(message.mentions?.everyone) || (message.mentions?.roles?.size || 0) > 0;
    if (!hasGhost) return;

    const targets = [];
    if (message.mentions.everyone) targets.push('@everyone/@here');
    if (mentionedUsers?.size) targets.push(...mentionedUsers.map((u) => `<@${u.id}>`).slice(0, 5));
    if (message.mentions.roles?.size) targets.push(...message.mentions.roles.map((r) => `<@&${r.id}>`).slice(0, 3));

    const risk = recordRiskEvent(db, message.guild.id, message.author.id, 'GHOST_PING', `Ghost ping: ${targets.join(', ')}`);
    const embed = createEmbed({
      title: '👻 Ghost Ping Tespit Edildi',
      color: COLORS.WARN,
      fields: [
        { name: 'Kullanıcı', value: `${message.author.tag} (\`${message.author.id}\`)`, inline: true },
        { name: 'Kanal', value: `<#${message.channel.id}>`, inline: true },
        { name: 'Hedef(ler)', value: targets.join(', ') || '-', inline: true },
        { name: 'Silinen Mesaj', value: (message.content || '-').slice(0, 500), inline: false },
        { name: 'Risk Skoru', value: `${risk.score} puan (${getRiskBadge(risk.score)})`, inline: true },
      ],
    });
    await sendLog(message.guild, db, 'guard_log_id', embed);
  });

  // 17. INVITE TRACKER EVENTS
  client.on('inviteCreate', (invite) => cacheInviteCreate(invite));
  client.on('inviteDelete', (invite) => cacheInviteDelete(invite));
}

async function inspectMessageContent(message, db, isEdit = false) {
  const content = message.content || '';
  const { normalized, compact } = normalizeForFilter(content);
  const settings = db.getSettings(message.guild.id);
  const wl = await checkWhitelist(db, message.guild, message.author.id, 'SPAM_RAID', { consumeQuota: false });

  // A) Blacklist İçerik Motoru (WORD / DOMAIN / INVITE) — homoglyph + zero-width bypass korumalı
  const contentBl = db.getActiveContentBlacklist(message.guild.id);
  for (const entry of contentBl) {
    const needle = normalizeForFilter(entry.target_id);
    if (normalized.includes(needle.normalized) || (needle.compact.length >= 4 && compact.includes(needle.compact))) {
      const riskCat = entry.type === 'DOMAIN' ? 'BLACKLIST_DOMAIN' : entry.type === 'INVITE' ? 'BLACKLIST_INVITE' : 'BLACKLIST_WORD';
      const riskInfo = recordRiskEvent(
        db,
        message.guild.id,
        message.author.id,
        isEdit ? 'MESSAGE_EDIT_BYPASS' : riskCat,
        `Blacklist [${entry.type}] eşleşmesi: ${entry.target_id}`
      );
      if (!settings.dry_run) {
        await message.delete().catch(() => {});
        const warn = await message.channel
          .send(`⛔ <@${message.author.id}>, mesajınız **Vatan Roleplay Kara Liste** kuralı nedeniyle silindi.`)
          .catch(() => null);
        if (warn) setTimeout(() => warn.delete().catch(() => {}), 6000);
        if (riskInfo.escalation && riskInfo.escalation !== 'TIMEOUT') {
          await punishExecutor(message.guild, db, message.author.id, 'BLACKLIST', riskInfo.escalation, `Risk eşiği aşıldı (${riskInfo.score})`);
        } else if (entry.severity === 'HIGH' || entry.severity === 'CRITICAL') {
          await message.member?.timeout(10 * 60 * 1000, `[Vatan Blacklist #${entry.id}] ${entry.type}: ${entry.target_id}`).catch(() => {});
        }
      }
      db.logIncident(
        message.guild.id,
        'BLACKLIST',
        message.author.id,
        message.channel.id,
        settings.dry_run ? 'DRY_RUN' : 'DELETE_WARN',
        `${isEdit ? '[EDIT BYPASS] ' : ''}Eşleşme [${entry.type}]: ${entry.target_id}`
      );
      const embed = createEmbed({
        title: `⛔ Kara Liste İçerik Yakalandı (${entry.type})${isEdit ? ' [Mesaj Düzenleme]' : ''}`,
        color: COLORS.BLACKLIST,
        fields: [
          { name: 'Kullanıcı', value: `${message.author.tag} (\`${message.author.id}\`)`, inline: true },
          { name: 'Kanal', value: `<#${message.channel.id}>`, inline: true },
          { name: 'Kural / Önem', value: `\`${entry.target_id}\` (${entry.severity})`, inline: true },
          { name: 'Risk Skoru', value: `${riskInfo.score} puan (${getRiskBadge(riskInfo.score)})`, inline: true },
          { name: 'Mesaj İçeriği', value: content.slice(0, 500) || '-', inline: false },
        ],
      });
      const row = entry.severity === 'CRITICAL' ? buildIncidentActionRow(message.author.id) : null;
      await sendLog(message.guild, db, 'blacklist_log_id', embed, {
        critical: entry.severity === 'CRITICAL',
        components: row ? [row] : [],
      });
      return;
    }
  }

  // B) Anti-Spam / Mention / Invite / Scam / Link Flood / CAPS
  const spamCfg = db.getModuleConfig(message.guild.id, 'SPAM_RAID');
  if (!spamCfg.enabled || wl.allowed) return;

  let violationReason = null;
  let riskCategory = 'SPAM_FLOOD';

  if (message.mentions.everyone) {
    violationReason = 'İzinsiz @everyone / @here etiketi';
    riskCategory = 'EVERYONE_SPAM';
  } else if (message.mentions.users.size + message.mentions.roles.size >= (settings.mention_threshold || 5)) {
    violationReason = `Aşırı etiketleme (${message.mentions.users.size + message.mentions.roles.size} etiket)`;
    riskCategory = 'MENTION_FLOOD';
  } else if (isDiscordInvite(normalized) || isDiscordInvite(compact)) {
    violationReason = 'İzinsiz Discord davet linki';
    riskCategory = 'INVITE_LINK';
  } else if (isScamText(normalized)) {
    violationReason = 'Şüpheli Scam / Phishing bağlantısı tespit edildi';
    riskCategory = 'SCAM_LINK';
  } else if (countUrls(content) >= (settings.link_flood_limit || 3)) {
    violationReason = `Link flood (${countUrls(content)} bağlantı tek mesajda)`;
    riskCategory = 'LINK_FLOOD';
  } else if (!isEdit) {
    const letters = content.replace(/[^a-zA-ZçğıöşüÇĞİÖŞÜ]/g, '');
    if (letters.length >= 15) {
      const upperCount = letters.replace(/[^A-ZÇĞİÖŞÜ]/g, '').length;
      if (upperCount / letters.length > 0.75) {
        violationReason = 'CAPS Flood (aşırı büyük harf)';
        riskCategory = 'CAPS_FLOOD';
      }
    }
  }

  if (!violationReason && !isEdit) {
    const key = `${message.guild.id}:${message.author.id}`;
    const now = Date.now();
    const windowMs = (settings.spam_window_sec || 5) * 1000;
    const history = (spamMap.get(key) || []).filter((m) => now - m.timestamp <= windowMs);
    history.push({ content: normalized.trim(), timestamp: now });
    spamMap.set(key, history);

    const repeats = history.filter((m) => m.content && m.content === normalized.trim()).length;
    if (repeats >= 3) {
      violationReason = `Tekrarlı mesaj spam (${repeats}x)`;
    } else if (history.length >= (settings.spam_threshold || 6)) {
      violationReason = `Mesaj flood (${history.length} mesaj / ${settings.spam_window_sec}sn)`;
    }
  }

  if (violationReason) {
    if (isEdit) violationReason = `[Mesaj Düzenleme Bypass] ${violationReason}`;
    const riskInfo = recordRiskEvent(
      db,
      message.guild.id,
      message.author.id,
      isEdit ? 'MESSAGE_EDIT_BYPASS' : riskCategory,
      violationReason
    );
    let actionResult = 'DRY_RUN';
    if (!settings.dry_run) {
      await message.delete().catch(() => {});
      const warn = await message.channel
        .send(`⚠️ <@${message.author.id}>, **${violationReason}** nedeniyle mesajınız silindi.`)
        .catch(() => null);
      if (warn) setTimeout(() => warn.delete().catch(() => {}), 6000);
      const escalatedPunishment =
        riskCategory === 'SCAM_LINK' ? 'BAN' : riskInfo.escalation || spamCfg.punishment;
      actionResult = await punishExecutor(
        message.guild,
        db,
        message.author.id,
        'SPAM_RAID',
        escalatedPunishment,
        `${violationReason} (Risk: ${riskInfo.score})`
      );
    }
    db.logIncident(message.guild.id, 'SPAM_RAID', message.author.id, message.channel.id, actionResult, violationReason);
    const embed = createEmbed({
      title: `🛡️ Anti-Spam / İçerik Koruması${riskCategory === 'SCAM_LINK' ? ' [SCAM]' : ''}`,
      color: riskCategory === 'SCAM_LINK' ? COLORS.CRITICAL : COLORS.RAID,
      fields: [
        { name: 'Kullanıcı', value: `${message.author.tag} (\`${message.author.id}\`)`, inline: true },
        { name: 'Kanal', value: `<#${message.channel.id}>`, inline: true },
        { name: 'İşlem', value: actionResult, inline: true },
        { name: 'Risk Skoru', value: `${riskInfo.score} puan (${getRiskBadge(riskInfo.score)})`, inline: true },
        { name: 'Sebep', value: violationReason, inline: false },
        { name: 'İçerik', value: content.slice(0, 400) || '-', inline: false },
      ],
    });
    const row = riskInfo.score >= 70 || riskCategory === 'SCAM_LINK' ? buildIncidentActionRow(message.author.id) : null;
    await sendLog(message.guild, db, 'raid_log_id', embed, {
      critical: riskCategory === 'SCAM_LINK',
      components: row ? [row] : [],
    });
  }
}

module.exports = {
  registerGuards,
  jailMember,
  restoreMemberRoles,
  activatePanic,
  deactivatePanic,
  punishExecutor,
};
