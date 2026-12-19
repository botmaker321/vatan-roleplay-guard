const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const cron = require('node-cron');
const { ChannelType, OverwriteType } = require('discord.js');
const {
  COLORS,
  TaskQueue,
  createEmbed,
  sendLog,
  sleep,
  formatError,
  formatTimestamp,
} = require('./utils');
const { buildDailyDigestEmbed } = require('./security');

function getEncryptionKey() {
  const secret = (process.env.BACKUP_SECRET || '').trim();
  if (!secret) return null;
  return crypto.createHash('sha256').update(secret).digest();
}

function computeChecksum(dataObj) {
  return crypto.createHash('sha256').update(JSON.stringify(dataObj)).digest('hex');
}

function encryptPayload(plainText) {
  const key = getEncryptionKey();
  if (!key) return { encrypted: false, content: plainText };
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const envelope = {
    alg: 'aes-256-gcm',
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    data: ciphertext.toString('base64'),
  };
  return { encrypted: true, content: JSON.stringify(envelope, null, 2) };
}

function decryptPayload(rawText) {
  const parsed = JSON.parse(rawText);
  if (parsed && parsed.alg === 'aes-256-gcm' && parsed.iv && parsed.tag && parsed.data) {
    const key = getEncryptionKey();
    if (!key) throw new Error('Şifreli yedeği çözmek için .env içinde BACKUP_SECRET tanımlı olmalıdır.');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parsed.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(parsed.tag, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(parsed.data, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    return JSON.parse(decrypted);
  }
  return parsed;
}

function verifyBackupIntegrity(backup) {
  if (!backup) return { ok: false, reason: 'Yedek bulunamadı.' };
  const coreData = {
    guildData: backup.guildData,
    roles: backup.roles,
    channels: backup.channels,
    memberRoles: backup.memberRoles,
    emojis: backup.emojis,
  };
  const dbChecksum = computeChecksum(coreData);
  const checksumMatch = !backup.checksum || backup.checksum === dbChecksum;
  let diskStatus = 'Disk dosyası yok (sadece SQLite)';
  let diskOk = true;

  if (backup.file_path) {
    if (!fs.existsSync(backup.file_path)) {
      diskStatus = 'Disk dosyası bulunamadı!';
      diskOk = false;
    } else {
      try {
        const raw = fs.readFileSync(backup.file_path, 'utf8');
        const decoded = decryptPayload(raw);
        const fileCore = {
          guildData: decoded.guildData,
          roles: decoded.roles,
          channels: decoded.channels,
          memberRoles: decoded.memberRoles,
          emojis: decoded.emojis,
        };
        const fileChecksum = computeChecksum(fileCore);
        if (backup.checksum && fileChecksum !== backup.checksum) {
          diskStatus = 'UYARI: Disk dosyası SHA-256 hash eşleşmiyor!';
          diskOk = false;
        } else {
          diskStatus = backup.encrypted ? 'Doğrulandı (AES-256-GCM şifreli)' : 'Doğrulandı (JSON)';
        }
      } catch (err) {
        diskStatus = `Dosya okunamadı: ${formatError(err)}`;
        diskOk = false;
      }
    }
  }

  return {
    ok: checksumMatch && diskOk,
    expectedChecksum: backup.checksum || dbChecksum,
    computedDbChecksum: dbChecksum,
    checksumMatch,
    diskOk,
    diskStatus,
  };
}

const BACKUP_DIR = path.resolve(process.env.BACKUP_DIR || path.join(__dirname, 'backups'));
if (!fs.existsSync(BACKUP_DIR)) {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
}

const restoreQueue = new TaskQueue();
const deltaTimers = new Map();
const restoringGuilds = new Set();

function isGuildRestoring(guildId) {
  return restoringGuilds.has(guildId);
}

function serializeOverwrites(channel) {
  if (!channel.permissionOverwrites?.cache) return [];
  return channel.permissionOverwrites.cache.map((ov) => {
    const role = ov.type === OverwriteType.Role ? channel.guild.roles.cache.get(ov.id) : null;
    return {
      id: ov.id,
      type: ov.type,
      allow: ov.allow.bitfield.toString(),
      deny: ov.deny.bitfield.toString(),
      targetName: role ? role.name : null,
      isEveryone: ov.id === channel.guild.id,
    };
  });
}

async function captureGuildSnapshot(guild, db, { type = 'AUTO', name = null, createdBy = 'SYSTEM' } = {}) {
  const guildData = {
    name: guild.name,
    description: guild.description || null,
    iconURL: guild.iconURL({ extension: 'png', size: 1024 }) || null,
    bannerURL: guild.bannerURL({ extension: 'png', size: 1024 }) || null,
    splashURL: guild.splashURL({ extension: 'png', size: 1024 }) || null,
    verificationLevel: guild.verificationLevel,
    explicitContentFilter: guild.explicitContentFilter,
    defaultMessageNotifications: guild.defaultMessageNotifications,
    afkChannelId: guild.afkChannelId || null,
    afkTimeout: guild.afkTimeout,
    systemChannelId: guild.systemChannelId || null,
    rulesChannelId: guild.rulesChannelId || null,
    publicUpdatesChannelId: guild.publicUpdatesChannelId || null,
    preferredLocale: guild.preferredLocale || 'tr',
    vanityURLCode: guild.vanityURLCode || null,
  };

  await guild.roles.fetch().catch(() => {});
  await guild.channels.fetch().catch(() => {});

  const roles = guild.roles.cache
    .sort((a, b) => a.position - b.position)
    .map((role) => ({
      id: role.id,
      name: role.name,
      isEveryone: role.id === guild.id,
      color: role.color,
      hoist: role.hoist,
      mentionable: role.mentionable,
      position: role.position,
      permissions: role.permissions.bitfield.toString(),
      managed: role.managed,
      unicodeEmoji: role.unicodeEmoji || null,
    }));

  const channels = guild.channels.cache
    .filter((ch) => ch && !ch.isThread())
    .sort((a, b) => {
      if (a.type === ChannelType.GuildCategory && b.type !== ChannelType.GuildCategory) return -1;
      if (a.type !== ChannelType.GuildCategory && b.type === ChannelType.GuildCategory) return 1;
      return (a.rawPosition ?? a.position ?? 0) - (b.rawPosition ?? b.position ?? 0);
    })
    .map((ch) => ({
      id: ch.id,
      name: ch.name,
      type: ch.type,
      parentId: ch.parentId || null,
      parentName: ch.parent?.name || null,
      position: ch.rawPosition ?? ch.position ?? 0,
      topic: ch.topic || null,
      nsfw: Boolean(ch.nsfw),
      rateLimitPerUser: ch.rateLimitPerUser ?? 0,
      bitrate: ch.bitrate ?? null,
      userLimit: ch.userLimit ?? null,
      rtcRegion: ch.rtcRegion || null,
      defaultAutoArchiveDuration: ch.defaultAutoArchiveDuration ?? null,
      permissionOverwrites: serializeOverwrites(ch),
    }));

  let membersCollection = guild.members.cache;
  try {
    membersCollection = await guild.members.fetch();
  } catch {
    membersCollection = guild.members.cache;
  }

  const memberRoles = {};
  for (const [, member] of membersCollection) {
    const assignable = member.roles.cache
      .filter((r) => r.id !== guild.id && !r.managed)
      .map((r) => r.id);
    if (assignable.length > 0) {
      memberRoles[member.id] = assignable;
    }
  }

  const emojis = guild.emojis.cache.map((em) => ({
    id: em.id,
    name: em.name,
    animated: Boolean(em.animated),
    url: em.imageURL(),
  }));

  const now = new Date();
  const defaultName =
    name ||
    `${type === 'AUTO' ? 'Oto-Yedek' : type === 'DELTA' ? 'Delta-Yedek' : 'Manuel-Yedek'} ${now.toISOString().slice(0, 16).replace('T', ' ')}`;

  const coreData = { guildData, roles, channels, memberRoles, emojis };
  const checksum = computeChecksum(coreData);
  const hasSecret = Boolean(getEncryptionKey());

  const backup = db.createBackup({
    guildId: guild.id,
    name: defaultName,
    type,
    guildData,
    channels,
    roles,
    memberRoles,
    emojis,
    createdBy,
    checksum,
    encrypted: hasSecret,
  });

  const fileName = `backup_${backup.id}_${type}_${Date.now()}${hasSecret ? '.enc.json' : '.json'}`;
  const filePath = path.join(BACKUP_DIR, fileName);
  try {
    const payload = {
      id: backup.id,
      guildId: guild.id,
      name: defaultName,
      type,
      checksum,
      createdAt: backup.created_at,
      createdBy,
      guildData,
      roles,
      channels,
      memberRoles,
      emojis,
    };
    const out = encryptPayload(JSON.stringify(payload, null, 2));
    fs.writeFileSync(filePath, out.content, 'utf8');
    db.updateBackupFilePath(backup.id, filePath, checksum, out.encrypted);
    backup.file_path = filePath;
    backup.checksum = checksum;
    backup.encrypted = out.encrypted;
  } catch (err) {
    console.error('[Backup] JSON dosyası yazılamadı:', formatError(err));
  }

  if (guildData.vanityURLCode) {
    db.updateSettings(guild.id, { vanity_url: guildData.vanityURLCode });
  }

  if (type === 'AUTO' || type === 'DELTA') {
    const pruned = db.pruneBackups(guild.id, 24, 14);
    for (const old of pruned) {
      if (old.file_path && fs.existsSync(old.file_path)) {
        try {
          fs.unlinkSync(old.file_path);
        } catch {
          // Dosya zaten silinmiş olabilir.
        }
      }
    }
  }

  const embed = createEmbed({
    title: `Yedek Alındı • #${backup.id} (${type})`,
    color: COLORS.BACKUP,
    fields: [
      { name: 'İsim', value: defaultName, inline: true },
      { name: 'Tetikleyen', value: createdBy === 'SYSTEM' ? 'Sistem' : `<@${createdBy}>`, inline: true },
      { name: 'Bütünlük / Şifreleme', value: `${backup.encrypted ? '🔐 AES-256-GCM' : 'Standart JSON'} • \`${checksum.slice(0, 12)}...\``, inline: true },
      { name: 'Kapsam', value: `${roles.length} rol • ${channels.length} kanal • ${Object.keys(memberRoles).length} üye • ${emojis.length} emoji`, inline: false },
    ],
  });
  await sendLog(guild, db, 'backup_log_id', embed);

  return backup;
}

function scheduleDeltaBackup(guild, db, reason = 'Whitelist Değişikliği') {
  if (isGuildRestoring(guild.id)) return;
  const existingTimer = deltaTimers.get(guild.id);
  if (existingTimer) {
    clearTimeout(existingTimer);
  }
  const timer = setTimeout(async () => {
    deltaTimers.delete(guild.id);
    try {
      await captureGuildSnapshot(guild, db, {
        type: 'DELTA',
        name: `Delta: ${String(reason).slice(0, 60)}`,
        createdBy: 'SYSTEM',
      });
    } catch (err) {
      console.error('[Backup] Delta yedek hatası:', formatError(err));
    }
  }, 8000);
  deltaTimers.set(guild.id, timer);
}

function diffBackups(oldB, newB) {
  const oldRoles = new Map(oldB.roles.map((r) => [r.id, r]));
  const newRoles = new Map(newB.roles.map((r) => [r.id, r]));
  const addedRoles = [];
  const removedRoles = [];
  const changedRoles = [];

  for (const [id, r] of newRoles) {
    if (!oldRoles.has(id)) {
      addedRoles.push(r.name);
    } else {
      const o = oldRoles.get(id);
      const diffs = [];
      if (o.name !== r.name) diffs.push(`isim: ${o.name}→${r.name}`);
      if (o.color !== r.color) diffs.push('renk');
      if (o.permissions !== r.permissions) diffs.push('izinler');
      if (o.hoist !== r.hoist) diffs.push('hoist');
      if (o.mentionable !== r.mentionable) diffs.push('etiket');
      if (diffs.length) changedRoles.push(`${r.name} (${diffs.join(', ')})`);
    }
  }
  for (const [id, r] of oldRoles) {
    if (!newRoles.has(id)) removedRoles.push(r.name);
  }

  const oldCh = new Map(oldB.channels.map((c) => [c.id, c]));
  const newCh = new Map(newB.channels.map((c) => [c.id, c]));
  const addedChannels = [];
  const removedChannels = [];
  const changedChannels = [];

  for (const [id, c] of newCh) {
    if (!oldCh.has(id)) {
      addedChannels.push(c.name);
    } else {
      const o = oldCh.get(id);
      const diffs = [];
      if (o.name !== c.name) diffs.push(`isim: ${o.name}→${c.name}`);
      if ((o.topic || '') !== (c.topic || '')) diffs.push('konu');
      if (o.parentId !== c.parentId) diffs.push('kategori');
      if (o.rateLimitPerUser !== c.rateLimitPerUser) diffs.push('slowmode');
      if (JSON.stringify(o.permissionOverwrites) !== JSON.stringify(c.permissionOverwrites)) diffs.push('izinler');
      if (diffs.length) changedChannels.push(`${c.name} (${diffs.join(', ')})`);
    }
  }
  for (const [id, c] of oldCh) {
    if (!newCh.has(id)) removedChannels.push(c.name);
  }

  const oldEm = new Set(oldB.emojis.map((e) => e.id));
  const newEm = new Set(newB.emojis.map((e) => e.id));
  const addedEmojis = newB.emojis.filter((e) => !oldEm.has(e.id)).map((e) => e.name);
  const removedEmojis = oldB.emojis.filter((e) => !newEm.has(e.id)).map((e) => e.name);

  return {
    addedRoles,
    removedRoles,
    changedRoles,
    addedChannels,
    removedChannels,
    changedChannels,
    addedEmojis,
    removedEmojis,
  };
}

function buildOverwritePayload(guild, overwrites, roleIdMap) {
  const result = [];
  for (const ov of overwrites || []) {
    let targetId = ov.id;
    if (ov.isEveryone) {
      targetId = guild.id;
    } else if (ov.type === OverwriteType.Role) {
      if (roleIdMap.has(ov.id)) {
        targetId = roleIdMap.get(ov.id);
      } else if (!guild.roles.cache.has(ov.id) && ov.targetName) {
        const byName = guild.roles.cache.find((r) => r.name === ov.targetName);
        if (byName) targetId = byName.id;
        else continue;
      } else if (!guild.roles.cache.has(ov.id)) {
        continue;
      }
    }
    result.push({
      id: targetId,
      type: ov.type,
      allow: BigInt(ov.allow || '0'),
      deny: BigInt(ov.deny || '0'),
    });
  }
  return result;
}

async function restoreSingleRoleSnapshot(guild, snapRole) {
  if (!snapRole || snapRole.managed) return null;
  if (snapRole.isEveryone) {
    await guild.roles.everyone.setPermissions(BigInt(snapRole.permissions || '0'), 'Vatan Guard Yedek Geri Yükleme');
    return guild.roles.everyone;
  }
  const existing = guild.roles.cache.get(snapRole.id) || guild.roles.cache.find((r) => r.name === snapRole.name && !r.managed);
  const payload = {
    name: snapRole.name,
    color: snapRole.color,
    hoist: Boolean(snapRole.hoist),
    mentionable: Boolean(snapRole.mentionable),
    permissions: BigInt(snapRole.permissions || '0'),
    reason: 'Vatan Guard Yedek Geri Yükleme',
  };
  if (existing) {
    await existing.edit(payload);
    return existing;
  }
  return guild.roles.create(payload);
}

async function restoreSingleChannelSnapshot(guild, snapCh, roleIdMap, categoryIdMap) {
  const existing =
    guild.channels.cache.get(snapCh.id) ||
    guild.channels.cache.find((c) => c.name === snapCh.name && c.type === snapCh.type);

  let parentId = null;
  if (snapCh.type !== ChannelType.GuildCategory && snapCh.parentId) {
    parentId = categoryIdMap.get(snapCh.parentId) || (guild.channels.cache.has(snapCh.parentId) ? snapCh.parentId : null);
    if (!parentId && snapCh.parentName) {
      const catByName = guild.channels.cache.find((c) => c.type === ChannelType.GuildCategory && c.name === snapCh.parentName);
      if (catByName) parentId = catByName.id;
    }
  }

  const overwrites = buildOverwritePayload(guild, snapCh.permissionOverwrites, roleIdMap);

  const editData = {
    name: snapCh.name,
    position: snapCh.position,
    permissionOverwrites: overwrites,
    reason: 'Vatan Guard Yedek Geri Yükleme',
  };
  if (snapCh.type !== ChannelType.GuildCategory) {
    editData.parent = parentId;
  }
  if (snapCh.type === ChannelType.GuildText || snapCh.type === ChannelType.GuildAnnouncement || snapCh.type === ChannelType.GuildForum) {
    editData.topic = snapCh.topic || '';
    editData.nsfw = Boolean(snapCh.nsfw);
    editData.rateLimitPerUser = snapCh.rateLimitPerUser ?? 0;
  }
  if (snapCh.type === ChannelType.GuildVoice || snapCh.type === ChannelType.GuildStageVoice) {
    if (snapCh.bitrate) editData.bitrate = Math.min(snapCh.bitrate, guild.maximumBitrate || 96000);
    if (snapCh.userLimit !== null) editData.userLimit = snapCh.userLimit;
  }

  if (existing) {
    await existing.edit(editData);
    return existing;
  }

  return guild.channels.create({
    ...editData,
    type: snapCh.type,
  });
}

async function restoreBackup(guild, db, backupId, mode, targetQuery = null, progressCallback = null) {
  return restoreQueue.enqueue(async () => {
    const backup = db.getBackup(guild.id, backupId);
    if (!backup) {
      throw new Error(`#${backupId} ID'li yedek bulunamadı.`);
    }

    const report = async (text) => {
      if (typeof progressCallback === 'function') {
        await progressCallback(text).catch(() => {});
      }
    };

    const stats = {
      rolesRestored: 0,
      rolesFailed: 0,
      categoriesRestored: 0,
      channelsRestored: 0,
      channelsFailed: 0,
      overwritesRestored: 0,
      memberRolesAssigned: 0,
    };

    const roleIdMap = new Map();
    const categoryIdMap = new Map();
    restoringGuilds.add(guild.id);

    try {
      await guild.roles.fetch().catch(() => {});
      await guild.channels.fetch().catch(() => {});

      const botMember = guild.members.me;
      const botHighestPos = botMember ? botMember.roles.highest.position : 999;

      if (mode === 'SINGLE_ROLE') {
        if (!targetQuery) throw new Error('Lütfen geri yüklenecek rol ID veya adını girin.');
        const q = String(targetQuery).trim().toLowerCase();
        const snapRole = backup.roles.find((r) => r.id === q || r.name.toLowerCase() === q);
        if (!snapRole) throw new Error(`Yedekte "${targetQuery}" rolü bulunamadı.`);
        await report(`Rol geri yükleniyor: **${snapRole.name}**...`);
        const restored = await restoreSingleRoleSnapshot(guild, snapRole);
        if (restored) {
          roleIdMap.set(snapRole.id, restored.id);
          stats.rolesRestored++;
          if (!snapRole.isEveryone && !snapRole.managed) {
            await guild.members.fetch().catch(() => {});
            for (const [mId, rIds] of Object.entries(backup.memberRoles)) {
              if (!rIds.includes(snapRole.id)) continue;
              const m = guild.members.cache.get(mId);
              if (!m || m.roles.cache.has(restored.id)) continue;
              try {
                await m.roles.add(restored.id, 'Vatan Guard Tekil Rol Geri Yükleme');
                stats.memberRolesAssigned++;
                await sleep(250);
              } catch {
                // Yetki veya üye çıkış durumu.
              }
            }
          }
        }
        return { backup, stats };
      }

      if (mode === 'SINGLE_CHANNEL') {
        if (!targetQuery) throw new Error('Lütfen geri yüklenecek kanal ID veya adını girin.');
        const q = String(targetQuery).trim().toLowerCase();
        const snapCh = backup.channels.find((c) => c.id === q || c.name.toLowerCase() === q);
        if (!snapCh) throw new Error(`Yedekte "${targetQuery}" kanalı bulunamadı.`);
        await report(`Kanal geri yükleniyor: **${snapCh.name}**...`);
        const restored = await restoreSingleChannelSnapshot(guild, snapCh, roleIdMap, categoryIdMap);
        if (restored) stats.channelsRestored++;
        return { backup, stats };
      }

      if (mode === 'FULL' || mode === 'ROLES_ONLY') {
        await report(`1/5 Roller geri yükleniyor (${backup.roles.length} rol)...`);
        const rolePositions = [];
        for (const snapRole of backup.roles) {
          if (snapRole.managed) continue;
          try {
            const restored = await restoreSingleRoleSnapshot(guild, snapRole);
            if (restored) {
              roleIdMap.set(snapRole.id, restored.id);
              stats.rolesRestored++;
              if (!snapRole.isEveryone && snapRole.position < botHighestPos) {
                rolePositions.push({ role: restored.id, position: Math.max(1, snapRole.position) });
              }
            }
            await sleep(280);
          } catch {
            stats.rolesFailed++;
          }
        }
        if (rolePositions.length > 0) {
          await guild.roles.setPositions(rolePositions).catch(() => {});
        }
      } else {
        for (const snapRole of backup.roles) {
          const existing = guild.roles.cache.get(snapRole.id) || guild.roles.cache.find((r) => r.name === snapRole.name);
          if (existing) roleIdMap.set(snapRole.id, existing.id);
        }
      }

      if (mode === 'FULL' || mode === 'CHANNELS_ONLY') {
        const categories = backup.channels.filter((c) => c.type === ChannelType.GuildCategory);
        const regularChannels = backup.channels.filter((c) => c.type !== ChannelType.GuildCategory);

        await report(`2/5 Kategoriler geri yükleniyor (${categories.length} kategori)...`);
        for (const cat of categories) {
          try {
            const restored = await restoreSingleChannelSnapshot(guild, cat, roleIdMap, categoryIdMap);
            if (restored) {
              categoryIdMap.set(cat.id, restored.id);
              stats.categoriesRestored++;
            }
            await sleep(300);
          } catch {
            stats.channelsFailed++;
          }
        }

        await report(`3/5 Kanallar geri yükleniyor (${regularChannels.length} kanal)...`);
        for (const ch of regularChannels) {
          try {
            await restoreSingleChannelSnapshot(guild, ch, roleIdMap, categoryIdMap);
            stats.channelsRestored++;
            await sleep(300);
          } catch {
            stats.channelsFailed++;
          }
        }
      }

      if (mode === 'FULL' || mode === 'PERMISSIONS_ONLY' || mode === 'CHANNELS_ONLY') {
        await report('4/5 Kanal izin overwrites eşitleniyor...');
        for (const snapCh of backup.channels) {
          const ch =
            guild.channels.cache.get(snapCh.id) ||
            guild.channels.cache.find((c) => c.name === snapCh.name && c.type === snapCh.type);
          if (!ch) continue;
          try {
            const overwrites = buildOverwritePayload(guild, snapCh.permissionOverwrites, roleIdMap);
            await ch.permissionOverwrites.set(overwrites, 'Vatan Guard İzin Geri Yükleme');
            stats.overwritesRestored++;
            await sleep(280);
          } catch {
            // Kanal silinmiş veya yetki yetersiz.
          }
        }
      }

      if (mode === 'FULL' || mode === 'ROLES_ONLY') {
        await report('5/5 Üye rolleri dağıtılıyor...');
        await guild.members.fetch().catch(() => {});
        const entries = Object.entries(backup.memberRoles);
        let processed = 0;
        for (const [memberId, oldRoleIds] of entries) {
          const member = guild.members.cache.get(memberId);
          if (!member) continue;
          const mappedToAdd = oldRoleIds
            .map((oid) => roleIdMap.get(oid) || oid)
            .filter((rid) => {
              const r = guild.roles.cache.get(rid);
              return r && !r.managed && r.id !== guild.id && r.position < botHighestPos && !member.roles.cache.has(rid);
            });
          if (mappedToAdd.length > 0) {
            try {
              await member.roles.add(mappedToAdd, 'Vatan Guard Üye Rolleri Geri Yükleme');
              stats.memberRolesAssigned += mappedToAdd.length;
              await sleep(250);
            } catch {
              // Üye rolü verilemedi.
            }
          }
          processed++;
          if (processed % 25 === 0) {
            await report(`5/5 Üye rolleri dağıtılıyor... (${processed}/${entries.length})`);
          }
        }
      }

      return { backup, stats };
    } finally {
      restoringGuilds.delete(guild.id);
    }
  });
}

function startSchedulers(client, db) {
  // Her dakika: oto-backup zaman kontrolü + süresi dolan whitelist/blacklist/jail temizliği
  cron.schedule('* * * * *', async () => {
    const now = Date.now();
    const guildId = process.env.GUILD_ID;
    const guild = guildId ? client.guilds.cache.get(guildId) : client.guilds.cache.first();

    // 1. Süresi dolan whitelist kayıtları
    const expiredWl = db.purgeExpiredWhitelist(now);
    if (guild && expiredWl.length > 0) {
      const desc = expiredWl
        .map((w) => `• ${w.target_type === 'role' ? `<@&${w.target_id}>` : `<@${w.target_id}>`} — \`${w.module}\``)
        .join('\n');
      const embed = createEmbed({
        title: 'Süresi Dolan Whitelist Kayıtları Temizlendi',
        description: desc,
        color: COLORS.WHITELIST,
      });
      await sendLog(guild, db, 'whitelist_log_id', embed);
    }

    // 2. Süresi dolan blacklist kayıtları
    const expiredBl = db.purgeExpiredBlacklist(now);
    if (guild && expiredBl.length > 0) {
      const desc = expiredBl
        .map((b) => `• #${b.id} \`[${b.type}]\` ${b.target_id}`)
        .join('\n');
      const embed = createEmbed({
        title: 'Süresi Dolan Blacklist Kayıtları Temizlendi',
        description: desc,
        color: COLORS.BLACKLIST,
      });
      await sendLog(guild, db, 'blacklist_log_id', embed);
    }

    // 3. Süresi dolan jail kayıtları
    const expiredJails = db.getExpiredJails(now);
    if (guild && expiredJails.length > 0) {
      const settings = db.getSettings(guild.id);
      for (const jail of expiredJails) {
        if (jail.guild_id !== guild.id) continue;
        db.deleteJail(guild.id, jail.user_id);
        const member = await guild.members.fetch(jail.user_id).catch(() => null);
        if (member) {
          if (settings.jail_role_id && member.roles.cache.has(settings.jail_role_id)) {
            await member.roles.remove(settings.jail_role_id, 'Karantina süresi doldu').catch(() => {});
          }
          let saved = [];
          try { saved = JSON.parse(jail.saved_roles_json || '[]'); } catch {}
          const valid = saved.filter((rid) => guild.roles.cache.has(rid));
          if (valid.length > 0) {
            await member.roles.add(valid, 'Karantina süresi doldu — roller iade').catch(() => {});
          }
        }
      }
    }

    // 4. Oto-Backup aralığı kontrolü
    if (guild) {
      const settings = db.getSettings(guild.id);
      const intervalMs = Math.max(5, Number(settings.backup_interval_min) || 60) * 60 * 1000;
      const latestAuto = db.getLatestAutoBackup(guild.id);
      if (!latestAuto || now - latestAuto.created_at >= intervalMs) {
        try {
          await captureGuildSnapshot(guild, db, { type: 'AUTO', createdBy: 'SYSTEM' });
        } catch (err) {
          console.error('[Backup] Zamanlanmış oto-yedek hatası:', formatError(err));
        }
      }
    }
  });

  // Günlük tam yedek (her gün 04:00)
  cron.schedule('0 4 * * *', async () => {
    for (const [, guild] of client.guilds.cache) {
      try {
        await captureGuildSnapshot(guild, db, {
          type: 'AUTO',
          name: `Günlük Tam Yedek ${new Date().toISOString().slice(0, 10)}`,
          createdBy: 'SYSTEM',
        });
        db.decayRiskScores(guild.id, 10, 24 * 60 * 60 * 1000);
      } catch (err) {
        console.error('[Backup] Günlük tam yedek hatası:', formatError(err));
      }
    }
  });

  // Günlük güvenlik özeti raporu (her gün 09:00)
  cron.schedule('0 9 * * *', async () => {
    for (const [, guild] of client.guilds.cache) {
      try {
        const digestEmbed = buildDailyDigestEmbed(guild, db, 24);
        await sendLog(guild, db, 'guard_log_id', digestEmbed);
      } catch (err) {
        console.error('[Digest] Günlük rapor hatası:', formatError(err));
      }
    }
  });
}

module.exports = {
  BACKUP_DIR,
  isGuildRestoring,
  captureGuildSnapshot,
  scheduleDeltaBackup,
  diffBackups,
  restoreBackup,
  restoreSingleRoleSnapshot,
  restoreSingleChannelSnapshot,
  verifyBackupIntegrity,
  computeChecksum,
  getEncryptionKey,
  startSchedulers,
  formatTimestamp,
};
