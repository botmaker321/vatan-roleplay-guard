const {
  SlashCommandBuilder,
  ChannelType,
  PermissionFlagsBits,
  AttachmentBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  MessageFlags,
} = require('discord.js');
const {
  WHITELIST_MODULES,
  GUARD_MODULE_NAMES,
  PUNISHMENT_TYPES,
  BLACKLIST_TYPES,
  SEVERITY_TYPES,
} = require('./database');
const {
  COLORS,
  SETUP_CHANNELS,
  isOwner,
  safeIdExtract,
  parseDuration,
  formatDuration,
  formatTimestamp,
  formatError,
  createEmbed,
  sendLog,
  paginateItems,
  buildPaginationRow,
} = require('./utils');
const {
  captureGuildSnapshot,
  diffBackups,
  restoreBackup,
  verifyBackupIntegrity,
  getEncryptionKey,
} = require('./backup');
const {
  restoreMemberRoles,
  activatePanic,
  deactivatePanic,
  punishExecutor,
} = require('./guards');
const {
  getRiskBadge,
  buildDailyDigestEmbed,
} = require('./security');

const wlModuleChoices = WHITELIST_MODULES.map((m) => ({ name: m, value: m }));
const guardModuleChoices = GUARD_MODULE_NAMES.map((m) => ({ name: m, value: m }));
const punishmentChoices = PUNISHMENT_TYPES.map((p) => ({ name: p, value: p }));
const blacklistTypeChoices = BLACKLIST_TYPES.map((t) => ({ name: t, value: t }));
const severityChoices = SEVERITY_TYPES.map((s) => ({ name: s, value: s }));

function buildCommands() {
  return [
    new SlashCommandBuilder()
      .setName('kurulum')
      .setDescription('Vatan Roleplay Guard kanallarını ve Karantina rolünü otomatik kurar.'),

    new SlashCommandBuilder()
      .setName('whitelist')
      .setDescription('Süreli ve kotalı güvenli liste yönetimi (Sadece Owner).')
      .addSubcommand((sc) =>
        sc
          .setName('ekle')
          .setDescription('Kullanıcı veya rolü güvenli listeye ekler.')
          .addMentionableOption((o) => o.setName('hedef').setDescription('Kullanıcı veya rol').setRequired(true))
          .addStringOption((o) =>
            o.setName('modul').setDescription('Yetki modülü').setRequired(true).addChoices(...wlModuleChoices)
          )
          .addStringOption((o) => o.setName('sure').setDescription('Süre (1h, 1d, 7d, permanent)').setRequired(false))
          .addIntegerOption((o) => o.setName('limit').setDescription('Maksimum işlem sayısı (kota)').setMinValue(1).setRequired(false))
          .addIntegerOption((o) => o.setName('pencere_dk').setDescription('Kota zaman penceresi (dakika)').setMinValue(1).setRequired(false))
      )
      .addSubcommand((sc) =>
        sc
          .setName('cikar')
          .setDescription('Kullanıcı veya rolü güvenli listeden çıkarır.')
          .addMentionableOption((o) => o.setName('hedef').setDescription('Kullanıcı veya rol').setRequired(true))
          .addStringOption((o) =>
            o.setName('modul').setDescription('Belirli modül (boş bırakılırsa tümü)').setRequired(false).addChoices(...wlModuleChoices)
          )
      )
      .addSubcommand((sc) => sc.setName('liste').setDescription('Aktif güvenli listeyi sayfalı gösterir.'))
      .addSubcommand((sc) =>
        sc
          .setName('bilgi')
          .setDescription('Hedefin whitelist yetkilerini ve anlık kota kullanımını gösterir.')
          .addMentionableOption((o) => o.setName('hedef').setDescription('Kullanıcı veya rol').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('sifirla')
          .setDescription('Hedefin tüm whitelist kayıtlarını ve kota sayaçlarını sıfırlar.')
          .addMentionableOption((o) => o.setName('hedef').setDescription('Kullanıcı veya rol').setRequired(true))
      ),

    new SlashCommandBuilder()
      .setName('blacklist')
      .setDescription('Tam kapsamlı kara liste sistemi (Sadece Owner).')
      .addSubcommand((sc) =>
        sc
          .setName('ekle')
          .setDescription('Kara listeye yeni kayıt ekler.')
          .addStringOption((o) =>
            o.setName('tur').setDescription('Kayıt türü').setRequired(true).addChoices(...blacklistTypeChoices)
          )
          .addStringOption((o) => o.setName('hedef').setDescription('Kullanıcı/Bot ID, kelime, domain veya davet').setRequired(true))
          .addStringOption((o) => o.setName('sebep').setDescription('Ekleme sebebi').setRequired(true))
          .addStringOption((o) =>
            o.setName('onem').setDescription('Önem seviyesi').setRequired(false).addChoices(...severityChoices)
          )
          .addStringOption((o) => o.setName('sure').setDescription('Süre (1h, 1d, 7d, permanent)').setRequired(false))
          .addStringOption((o) => o.setName('kanit').setDescription('Kanıt linki veya açıklaması').setRequired(false))
      )
      .addSubcommand((sc) =>
        sc
          .setName('cikar')
          .setDescription('ID veya hedef bilgisiyle kara liste kaydını siler.')
          .addStringOption((o) => o.setName('id_veya_hedef').setDescription('Kayıt ID veya hedef').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('sorgula')
          .setDescription('Hedefin kara listede olup olmadığını sorgular.')
          .addStringOption((o) => o.setName('hedef').setDescription('ID, kelime, domain veya davet').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('liste')
          .setDescription('Kara listeyi sayfalı gösterir.')
          .addStringOption((o) =>
            o.setName('tur').setDescription('Tür filtresi').setRequired(false).addChoices(...blacklistTypeChoices)
          )
      )
      .addSubcommand((sc) => sc.setName('export').setDescription('Kara listeyi JSON dosyası olarak dışa aktarır.'))
      .addSubcommand((sc) =>
        sc
          .setName('import')
          .setDescription('JSON dosyasından kara listeye toplu kayıt ekler.')
          .addAttachmentOption((o) => o.setName('dosya').setDescription('JSON dosyası').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('temizle')
          .setDescription('Belirli türdeki veya tüm kara liste kayıtlarını siler.')
          .addStringOption((o) =>
            o
              .setName('tur')
              .setDescription('Temizlenecek tür')
              .setRequired(true)
              .addChoices({ name: 'ALL (Tümü)', value: 'ALL' }, ...blacklistTypeChoices)
          )
      ),

    new SlashCommandBuilder()
      .setName('guard')
      .setDescription('Guard modülleri ve güvenlik sağlık yönetimi (Sadece Owner).')
      .addSubcommand((sc) => sc.setName('durum').setDescription('Vatan Roleplay Guard sağlık panelini gösterir.'))
      .addSubcommand((sc) =>
        sc
          .setName('modul')
          .setDescription('Bir guard modülünü açar/kapatır veya ceza tipini değiştirir.')
          .addStringOption((o) =>
            o.setName('ad').setDescription('Modül adı').setRequired(true).addChoices(...guardModuleChoices)
          )
          .addStringOption((o) =>
            o
              .setName('durum')
              .setDescription('Aç veya kapat')
              .setRequired(true)
              .addChoices({ name: 'Aç', value: 'ac' }, { name: 'Kapat', value: 'kapat' })
          )
          .addStringOption((o) =>
            o.setName('ceza').setDescription('Ceza tipi').setRequired(false).addChoices(...punishmentChoices)
          )
      )
      .addSubcommand((sc) =>
        sc
          .setName('rol-geri-ver')
          .setDescription('Jail veya rol sökme işlemi gören üyenin rollerini geri verir.')
          .addUserOption((o) => o.setName('uye').setDescription('Üye').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('test-modu')
          .setDescription('Dry-run (sadece loglama) modunu açar veya kapatır.')
          .addStringOption((o) =>
            o
              .setName('durum')
              .setDescription('Aç veya kapat')
              .setRequired(true)
              .addChoices({ name: 'Aç', value: 'ac' }, { name: 'Kapat', value: 'kapat' })
          )
      ),

    new SlashCommandBuilder()
      .setName('panic')
      .setDescription('Sunucu acil lockdown (Panic) modu (Sadece Owner).')
      .addSubcommand((sc) =>
        sc
          .setName('ac')
          .setDescription('Tüm kanalları kilitler.')
          .addStringOption((o) => o.setName('sebep').setDescription('Lockdown sebebi').setRequired(false))
      )
      .addSubcommand((sc) => sc.setName('kapat').setDescription('Kilitleri açıp eski kanal izinlerini geri yükler.')),

    new SlashCommandBuilder()
      .setName('backup')
      .setDescription('Oto-backup ve snapshot geri yükleme sistemi (Sadece Owner).')
      .addSubcommand((sc) =>
        sc
          .setName('al')
          .setDescription('Sunucunun anlık tam yedeğini alır.')
          .addStringOption((o) => o.setName('isim').setDescription('Yedek ismi').setRequired(false))
      )
      .addSubcommand((sc) => sc.setName('liste').setDescription('Kayıtlı yedekleri sayfalı listeler.'))
      .addSubcommand((sc) =>
        sc
          .setName('bilgi')
          .setDescription('Yedeğin ayrıntılarını gösterir.')
          .addIntegerOption((o) => o.setName('id').setDescription('Yedek ID').setMinValue(1).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('karsilastir')
          .setDescription('İki yedek arasındaki farkları raporlar.')
          .addIntegerOption((o) => o.setName('eski_id').setDescription('Eski yedek ID').setMinValue(1).setRequired(true))
          .addIntegerOption((o) => o.setName('yeni_id').setDescription('Yeni yedek ID').setMinValue(1).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('yukle')
          .setDescription('Seçili yedeği sunucuya geri yükler.')
          .addIntegerOption((o) => o.setName('id').setDescription('Yedek ID').setMinValue(1).setRequired(true))
          .addStringOption((o) =>
            o
              .setName('mod')
              .setDescription('Geri yükleme modu')
              .setRequired(true)
              .addChoices(
                { name: 'FULL (Tam Sunucu)', value: 'FULL' },
                { name: 'ROLES_ONLY (Sadece Roller ve Üye Rolleri)', value: 'ROLES_ONLY' },
                { name: 'CHANNELS_ONLY (Sadece Kategoriler ve Kanallar)', value: 'CHANNELS_ONLY' },
                { name: 'PERMISSIONS_ONLY (Sadece İzin Overwrites)', value: 'PERMISSIONS_ONLY' },
                { name: 'SINGLE_ROLE (Tekil Rol)', value: 'SINGLE_ROLE' },
                { name: 'SINGLE_CHANNEL (Tekil Kanal)', value: 'SINGLE_CHANNEL' }
              )
          )
          .addStringOption((o) => o.setName('hedef').setDescription('SINGLE_ROLE / SINGLE_CHANNEL için ad veya ID').setRequired(false))
      )
      .addSubcommand((sc) =>
        sc
          .setName('sabitle')
          .setDescription('Yedeğin otomatik silinmesini engeller / kaldırır (pin toggle).')
          .addIntegerOption((o) => o.setName('id').setDescription('Yedek ID').setMinValue(1).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('sil')
          .setDescription('Seçili yedeği siler.')
          .addIntegerOption((o) => o.setName('id').setDescription('Yedek ID').setMinValue(1).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('oto-ayar')
          .setDescription('Otomatik backup aralığını ayarlar (dakika).')
          .addIntegerOption((o) => o.setName('dakika').setDescription('Dakika (5 - 1440)').setMinValue(5).setMaxValue(1440).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('indir')
          .setDescription('Yedek verisini JSON dosyası olarak indirir.')
          .addIntegerOption((o) => o.setName('id').setDescription('Yedek ID').setMinValue(1).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('butunluk')
          .setDescription('Yedeğin SHA-256 hash ve şifreli disk dosyası bütünlüğünü doğrular.')
          .addIntegerOption((o) => o.setName('id').setDescription('Yedek ID').setMinValue(1).setRequired(true))
      ),

    new SlashCommandBuilder()
      .setName('guvenlik')
      .setDescription('Risk motoru, Anti-Nuke, Honeypot ve gelişmiş güvenlik ayarları (Sadece Owner).')
      .addSubcommand((sc) =>
        sc
          .setName('risk')
          .setDescription('Üyenin risk skorunu, olay geçmişini ve güvenlik notlarını gösterir.')
          .addUserOption((o) => o.setName('uye').setDescription('Hedef üye').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('risk-sifirla')
          .setDescription('Üyenin risk skorunu ve olay kayıtlarını sıfırlar.')
          .addUserOption((o) => o.setName('uye').setDescription('Hedef üye').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('not-ekle')
          .setDescription('Üye profiline yönetici güvenlik notu ekler.')
          .addUserOption((o) => o.setName('uye').setDescription('Hedef üye').setRequired(true))
          .addStringOption((o) => o.setName('not').setDescription('Güvenlik notu').setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('not-sil')
          .setDescription('Kayıtlı güvenlik notunu ID ile siler.')
          .addIntegerOption((o) => o.setName('id').setDescription('Not ID').setMinValue(1).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('tehdit-raporu')
          .setDescription('Belirli saat aralığı için kapsamlı tehdit ve olay raporu üretir.')
          .addIntegerOption((o) => o.setName('saat').setDescription('Saat aralığı (1 - 720, varsayılan 24)').setMinValue(1).setMaxValue(720).setRequired(false))
      )
      .addSubcommand((sc) =>
        sc
          .setName('olaylar')
          .setDescription('Kaydedilen guard/güvenlik olaylarını sayfalı görüntüler.')
          .addStringOption((o) => o.setName('modul').setDescription('İsteğe bağlı modül filtresi (ör. BAN, SPAM_RAID, BLACKLIST)').setRequired(false))
      )
      .addSubcommand((sc) =>
        sc
          .setName('tuzak-kur')
          .setDescription('Spam/raid botlarını yakalamak için Honeypot (tuzak kanal) oluşturur.')
          .addStringOption((o) =>
            o
              .setName('aksiyon')
              .setDescription('Tuzağa düşen hesaba uygulanacak işlem')
              .setRequired(false)
              .addChoices(
                { name: 'BAN', value: 'BAN' },
                { name: 'JAIL', value: 'JAIL' },
                { name: 'KICK', value: 'KICK' }
              )
          )
      )
      .addSubcommand((sc) => sc.setName('tuzak-kapat').setDescription('Honeypot (tuzak kanal) korumasını devre dışı bırakır.'))
      .addSubcommand((sc) =>
        sc
          .setName('anti-nuke')
          .setDescription('Global Anti-Nuke Surge eşiğini ayarlar (kısa sürede toplu yıkım).')
          .addIntegerOption((o) => o.setName('limit').setDescription('Maksimum yıkıcı işlem (2 - 20)').setMinValue(2).setMaxValue(20).setRequired(true))
          .addIntegerOption((o) => o.setName('pencere_sn').setDescription('Zaman penceresi saniye (5 - 120)').setMinValue(5).setMaxValue(120).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('alt-ayar')
          .setDescription('Alt-hesap gün sınırını ve uygulanacak işlemi ayarlar.')
          .addIntegerOption((o) => o.setName('gun').setDescription('Minimum hesap yaşı (gün, 1 - 365)').setMinValue(1).setMaxValue(365).setRequired(true))
          .addStringOption((o) =>
            o
              .setName('aksiyon')
              .setDescription('Uygulanacak işlem')
              .setRequired(true)
              .addChoices(
                { name: 'JAIL', value: 'JAIL' },
                { name: 'KICK', value: 'KICK' },
                { name: 'LOG_ONLY', value: 'LOG_ONLY' }
              )
          )
      )
      .addSubcommand((sc) =>
        sc
          .setName('raid-ayar')
          .setDescription('Join Flood (Anti-Raid) otomatik Panic eşiğini ayarlar.')
          .addIntegerOption((o) => o.setName('limit').setDescription('Giriş sayısı eşiği (3 - 50)').setMinValue(3).setMaxValue(50).setRequired(true))
          .addIntegerOption((o) => o.setName('pencere_sn').setDescription('Zaman penceresi saniye (5 - 120)').setMinValue(5).setMaxValue(120).setRequired(true))
      )
      .addSubcommand((sc) =>
        sc
          .setName('ghost-ping')
          .setDescription('Ghost ping (silinen etiketli mesaj) korumasını açar/kapatır.')
          .addStringOption((o) =>
            o
              .setName('durum')
              .setDescription('Aç veya kapat')
              .setRequired(true)
              .addChoices({ name: 'Aç', value: 'ac' }, { name: 'Kapat', value: 'kapat' })
          )
      )
      .addSubcommand((sc) =>
        sc
          .setName('davet-takip')
          .setDescription('Girişlerde kullanılan davet kodunu ve davet edeni izler.')
          .addStringOption((o) =>
            o
              .setName('durum')
              .setDescription('Aç veya kapat')
              .setRequired(true)
              .addChoices({ name: 'Aç', value: 'ac' }, { name: 'Kapat', value: 'kapat' })
          )
      ),
  ];
}

function renderWhitelistPage(db, guildId, page, userId) {
  const rows = db.listWhitelist(guildId);
  const paged = paginateItems(rows, page, 8);
  const lines = paged.items.map((w) => {
    const target = w.target_type === 'role' ? `<@&${w.target_id}>` : `<@${w.target_id}>`;
    const quota = w.quota_limit ? `${w.quota_limit}/${Math.round((w.quota_window_sec || 60) / 60)}dk` : 'Sınırsız';
    const exp = w.expires_at ? formatTimestamp(w.expires_at) : 'Kalıcı';
    return `• ${target} | \`${w.module}\` | Kota: **${quota}** | Bitiş: ${exp}`;
  });
  const embed = createEmbed({
    title: `🛡️ Güvenli Liste (${paged.totalItems} kayıt)`,
    description: lines.length ? lines.join('\n') : 'Güvenli listede aktif kayıt bulunmuyor.',
    color: COLORS.WHITELIST,
  });
  const components = paged.totalPages > 1 ? [buildPaginationRow('wl_page', paged.page, paged.totalPages, userId)] : [];
  return { embeds: [embed], components };
}

function renderBlacklistPage(db, guildId, typeFilter, page, userId) {
  const filter = typeFilter === 'ALL' ? null : typeFilter;
  const rows = db.listBlacklist(guildId, filter);
  const paged = paginateItems(rows, page, 8);
  const lines = paged.items.map((b) => {
    const exp = b.expires_at ? formatTimestamp(b.expires_at) : 'Kalıcı';
    return `• **#${b.id}** \`[${b.type}]\` \`${b.target_id}\` (${b.severity})\n  ↳ ${b.reason.slice(0, 80)} • Bitiş: ${exp}`;
  });
  const embed = createEmbed({
    title: `⛔ Kara Liste ${filter ? `(${filter})` : '(Tümü)'} — ${paged.totalItems} kayıt`,
    description: lines.length ? lines.join('\n') : 'Kara listede aktif kayıt bulunmuyor.',
    color: COLORS.BLACKLIST,
  });
  const components =
    paged.totalPages > 1
      ? [buildPaginationRow(`bl_page_${filter || 'ALL'}`, paged.page, paged.totalPages, userId)]
      : [];
  return { embeds: [embed], components };
}

function renderBackupPage(db, guildId, page, userId) {
  const rows = db.listBackups(guildId);
  const paged = paginateItems(rows, page, 8);
  const lines = paged.items.map((b) => {
    const pinIcon = b.pinned ? '📌 ' : '';
    return `• ${pinIcon}**#${b.id}** \`[${b.type}]\` **${b.name}**\n  ↳ ${b.roleCount} rol • ${b.channelCount} kanal • ${b.memberCount} üye • ${formatTimestamp(b.created_at)}`;
  });
  const embed = createEmbed({
    title: `💾 Sunucu Yedekleri (${paged.totalItems} kayıt)`,
    description: lines.length ? lines.join('\n') : 'Henüz alınmış yedek bulunmuyor.',
    color: COLORS.BACKUP,
  });
  const components = paged.totalPages > 1 ? [buildPaginationRow('bk_page', paged.page, paged.totalPages, userId)] : [];
  return { embeds: [embed], components };
}

function renderIncidentsPage(db, guildId, moduleFilter, page, userId) {
  const filter = moduleFilter === 'ALL' ? null : moduleFilter;
  const rows = db.searchIncidents(guildId, filter, 120);
  const paged = paginateItems(rows, page, 6);
  const lines = paged.items.map((r) => {
    const exec = r.executor_id ? `<@${r.executor_id}>` : 'Bilinmiyor';
    return `• **#${r.id}** \`[${r.module}]\` — ${exec} • ${r.action_taken} • ${formatTimestamp(r.created_at)}\n  ↳ ${String(r.details).slice(0, 110)}`;
  });
  const embed = createEmbed({
    title: `📜 Olay Kayıtları ${filter ? `(${filter})` : '(Tümü)'} — ${paged.totalItems} kayıt`,
    description: lines.length ? lines.join('\n') : 'Eşleşen olay kaydı bulunamadı.',
    color: COLORS.INFO,
  });
  const components =
    paged.totalPages > 1
      ? [buildPaginationRow(`inc_page_${filter || 'ALL'}`, paged.page, paged.totalPages, userId)]
      : [];
  return { embeds: [embed], components };
}

async function handleButtonInteraction(interaction, db) {
  const customId = interaction.customId;
  const guild = interaction.guild;
  if (!guild) return;

  // Canlı güvenlik müdahale butonları & panel butonları (Sadece Root Owners)
  if (
    customId.startsWith('sec_') ||
    customId === 'dash_backup' ||
    customId === 'dash_report'
  ) {
    if (!isOwner(interaction.user.id)) {
      return interaction.reply({
        content: '⛔ Bu güvenlik butonlarını yalnızca **Root Owners (`OWNER_IDS`)** kullanabilir.',
        flags: MessageFlags.Ephemeral,
      });
    }

    if (customId === 'sec_panic_toggle') {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const s = db.getSettings(guild.id);
      if (s.panic_active) {
        const res = await deactivatePanic(guild, db, interaction.user.id);
        return interaction.editReply(`✅ Panic modu kapatıldı (**${res.restoredCount}** kanal izni geri yüklendi).`);
      }
      const res = await activatePanic(guild, db, interaction.user.id, 'İnteraktif panel butonu');
      return interaction.editReply(`🚨 Panic modu aktif edildi (**${res.lockedCount}** kanal kilitlendi).`);
    }

    if (customId === 'dash_backup') {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const snap = await captureGuildSnapshot(guild, db, {
        type: 'MANUAL',
        name: 'Panel Hızlı Yedek',
        createdBy: interaction.user.id,
      });
      return interaction.editReply(`💾 Hızlı yedek oluşturuldu: **#${snap.id}** (${snap.roles.length} rol, ${snap.channels.length} kanal).`);
    }

    if (customId === 'dash_report') {
      const digest = buildDailyDigestEmbed(guild, db, 24);
      return interaction.reply({ embeds: [digest], flags: MessageFlags.Ephemeral });
    }

    const [action, targetId] = customId.split(':');
    if (!targetId || !/^\d{15,22}$/.test(targetId)) {
      return interaction.reply({ content: '❌ Geçersiz hedef kullanıcı ID.', flags: MessageFlags.Ephemeral });
    }
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });

    if (action === 'sec_ban') {
      const res = await punishExecutor(guild, db, targetId, 'MANUAL_ACTION', 'BAN', `Buton: ${interaction.user.tag}`);
      db.logIncident(guild.id, 'MANUAL_ACTION', interaction.user.id, targetId, res, 'İnteraktif Banla butonu kullanıldı');
      return interaction.editReply(`🔨 <@${targetId}> için işlem sonucu: **${res}**`);
    }
    if (action === 'sec_jail') {
      const res = await punishExecutor(guild, db, targetId, 'MANUAL_ACTION', 'JAIL', `Buton: ${interaction.user.tag}`);
      db.logIncident(guild.id, 'MANUAL_ACTION', interaction.user.id, targetId, res, 'İnteraktif Karantina butonu kullanıldı');
      return interaction.editReply(`🔒 <@${targetId}> için işlem sonucu: **${res}**`);
    }
    if (action === 'sec_strip') {
      const res = await punishExecutor(guild, db, targetId, 'MANUAL_ACTION', 'REMOVE_ROLES', `Buton: ${interaction.user.tag}`);
      db.logIncident(guild.id, 'MANUAL_ACTION', interaction.user.id, targetId, res, 'İnteraktif Rolleri Sök butonu kullanıldı');
      return interaction.editReply(`🧹 <@${targetId}> için işlem sonucu: **${res}**`);
    }
    if (action === 'sec_restore') {
      const member = await guild.members.fetch(targetId).catch(() => null);
      if (!member) return interaction.editReply('❌ Üye sunucuda bulunamadı.');
      const res = await restoreMemberRoles(guild, db, member, `İnteraktif buton: ${interaction.user.tag}`);
      return interaction.editReply(`✅ <@${targetId}> — ${res.text}`);
    }
  }

  const parts = customId.split(':');
  const prefix = parts[0];
  const page = Number(parts[1] || 1);
  const ownerId = parts[2];

  if (!isOwner(interaction.user.id) && interaction.user.id !== ownerId) {
    return interaction.reply({ content: '❌ Bu butonları sadece komutu çalıştıran sahip kullanabilir.', flags: MessageFlags.Ephemeral });
  }

  if (prefix === 'wl_page') {
    const payload = renderWhitelistPage(db, guild.id, page, ownerId);
    return interaction.update(payload);
  }
  if (prefix.startsWith('bl_page_')) {
    const typeFilter = prefix.replace('bl_page_', '');
    const payload = renderBlacklistPage(db, guild.id, typeFilter, page, ownerId);
    return interaction.update(payload);
  }
  if (prefix === 'bk_page') {
    const payload = renderBackupPage(db, guild.id, page, ownerId);
    return interaction.update(payload);
  }
  if (prefix.startsWith('inc_page_')) {
    const modFilter = prefix.replace('inc_page_', '');
    const payload = renderIncidentsPage(db, guild.id, modFilter, page, ownerId);
    return interaction.update(payload);
  }
}

async function handleCommand(interaction, db) {
  if (!interaction.guild) {
    return interaction.reply({ content: '❌ Bu bot sadece sunucu içinde kullanılabilir.', flags: MessageFlags.Ephemeral });
  }

  if (!isOwner(interaction.user.id)) {
    return interaction.reply({
      embeds: [
        createEmbed({
          title: '⛔ Yetkisiz Erişim',
          description: 'Bu komut yalnızca **Vatan Roleplay Root Owners (`OWNER_IDS`)** tarafından kullanılabilir.',
          color: COLORS.CRITICAL,
        }),
      ],
      flags: MessageFlags.Ephemeral,
    });
  }

  const guild = interaction.guild;
  const cmd = interaction.commandName;
  const sub = interaction.options.getSubcommand(false);

  // ==================== /kurulum ====================
  if (cmd === 'kurulum') {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const botId = guild.client.user.id;
    const settings = db.getSettings(guild.id);

    // 1. Vatan Guard Kategorisi
    let category =
      (settings.category_id && guild.channels.cache.get(settings.category_id)) ||
      guild.channels.cache.find((c) => c.type === ChannelType.GuildCategory && c.name === 'Vatan Guard');

    if (!category) {
      category = await guild.channels.create({
        name: 'Vatan Guard',
        type: ChannelType.GuildCategory,
        permissionOverwrites: [
          { id: guild.id, deny: [PermissionFlagsBits.ViewChannel] },
          { id: botId, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.EmbedLinks, PermissionFlagsBits.ManageChannels] },
        ],
        reason: 'Vatan Roleplay Guard otomatik kurulum',
      });
    }

    const patch = { category_id: category.id };
    const createdChannels = [];

    for (const def of SETUP_CHANNELS) {
      let ch =
        (settings[def.key] && guild.channels.cache.get(settings[def.key])) ||
        guild.channels.cache.find((c) => c.parentId === category.id && c.name === def.name);
      if (!ch) {
        ch = await guild.channels.create({
          name: def.name,
          type: ChannelType.GuildText,
          parent: category.id,
          topic: def.topic,
          permissionOverwrites: [
            { id: guild.id, deny: [PermissionFlagsBits.ViewChannel] },
            { id: botId, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.EmbedLinks, PermissionFlagsBits.AttachFiles] },
          ],
          reason: 'Vatan Roleplay Guard otomatik kurulum',
        });
      }
      patch[def.key] = ch.id;
      createdChannels.push(`<#${ch.id}>`);
    }

    // 2. @Karantina (Jail) Rolü
    let jailRole =
      (settings.jail_role_id && guild.roles.cache.get(settings.jail_role_id)) ||
      guild.roles.cache.find((r) => r.name === 'Karantina');

    if (!jailRole) {
      jailRole = await guild.roles.create({
        name: 'Karantina',
        color: 0x2f3136,
        hoist: true,
        mentionable: false,
        permissions: 0n,
        reason: 'Vatan Roleplay Guard Jail rolü kurulumu',
      });
    }
    patch.jail_role_id = jailRole.id;

    // Karantina izinlerini mevcut kanallara uygula
    let configuredOverwrites = 0;
    for (const [, ch] of guild.channels.cache) {
      if (ch.isThread() || ch.type === ChannelType.GuildCategory) continue;
      if (ch.parentId === category.id) continue;
      try {
        await ch.permissionOverwrites.edit(jailRole.id, {
          SendMessages: false,
          SendMessagesInThreads: false,
          AddReactions: false,
          Speak: false,
          Connect: false,
          CreatePublicThreads: false,
          CreatePrivateThreads: false,
        });
        configuredOverwrites++;
      } catch {
        // İzin atlandı.
      }
    }

    if (guild.vanityURLCode) {
      patch.vanity_url = guild.vanityURLCode;
    }

    db.updateSettings(guild.id, patch);

    // İlk yedeği al
    let initialBackupText = 'Mevcut yedek zaten var.';
    if (db.countBackups(guild.id) === 0) {
      const snap = await captureGuildSnapshot(guild, db, {
        type: 'MANUAL',
        name: 'Kurulum İlk Yedeği',
        createdBy: interaction.user.id,
      });
      initialBackupText = `Oluşturuldu (#${snap.id})`;
    }

    return interaction.editReply({
      embeds: [
        createEmbed({
          title: '✅ Vatan Roleplay Guard Kurulumu Tamamlandı',
          color: COLORS.SUCCESS,
          fields: [
            { name: 'Kategori', value: `${category.name} (\`${category.id}\`)`, inline: true },
            { name: 'Karantina Rolü', value: `<@&${jailRole.id}> (\`${configuredOverwrites}\` kanal ayarlandı)`, inline: true },
            { name: 'Log Kanalları', value: createdChannels.join('\n'), inline: false },
            { name: 'İlk Yedek', value: initialBackupText, inline: true },
          ],
        }),
      ],
    });
  }

  // ==================== /whitelist ====================
  if (cmd === 'whitelist') {
    if (sub === 'ekle') {
      const mentionable = interaction.options.getMentionable('hedef', true);
      const moduleName = interaction.options.getString('modul', true);
      const sureStr = interaction.options.getString('sure');
      const limit = interaction.options.getInteger('limit');
      const windowMin = interaction.options.getInteger('pencere_dk');

      const isRole = mentionable.constructor?.name === 'Role' || Boolean(mentionable.hexColor);
      const targetType = isRole ? 'role' : 'user';
      const targetId = mentionable.id;

      let expiresAt = null;
      if (sureStr) {
        try {
          const ms = parseDuration(sureStr);
          if (ms) expiresAt = Date.now() + ms;
        } catch (err) {
          return interaction.reply({ content: `❌ ${formatError(err)}`, flags: MessageFlags.Ephemeral });
        }
      }

      const quotaLimit = limit || null;
      const quotaWindowSec = limit ? (windowMin || 10) * 60 : null;

      db.addWhitelist({
        guildId: guild.id,
        targetId,
        targetType,
        module: moduleName,
        quotaLimit,
        quotaWindowSec,
        expiresAt,
        addedBy: interaction.user.id,
      });

      const embed = createEmbed({
        title: '✅ Whitelist Eklendi',
        color: COLORS.WHITELIST,
        fields: [
          { name: 'Hedef', value: targetType === 'role' ? `<@&${targetId}>` : `<@${targetId}>`, inline: true },
          { name: 'Modül', value: `\`${moduleName}\``, inline: true },
          { name: 'Süre', value: expiresAt ? formatTimestamp(expiresAt) : 'Kalıcı', inline: true },
          { name: 'Kota', value: quotaLimit ? `${quotaLimit} işlem / ${Math.round(quotaWindowSec / 60)} dk` : 'Sınırsız', inline: true },
          { name: 'Ekleyen', value: `<@${interaction.user.id}>`, inline: true },
        ],
      });
      await sendLog(guild, db, 'whitelist_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'cikar') {
      const mentionable = interaction.options.getMentionable('hedef', true);
      const moduleName = interaction.options.getString('modul');
      const removed = db.removeWhitelist(guild.id, mentionable.id, moduleName);
      if (removed === 0) {
        return interaction.reply({ content: 'ℹ️ Belirtilen kriterde aktif whitelist kaydı bulunamadı.', flags: MessageFlags.Ephemeral });
      }
      const embed = createEmbed({
        title: '🗑️ Whitelist Çıkarıldı',
        color: COLORS.WARN,
        fields: [
          { name: 'Hedef', value: `<@${mentionable.id}> / \`${mentionable.id}\``, inline: true },
          { name: 'Modül', value: moduleName ? `\`${moduleName}\`` : 'Tümü', inline: true },
          { name: 'Silinen Kayıt', value: `${removed}`, inline: true },
        ],
      });
      await sendLog(guild, db, 'whitelist_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'liste') {
      const payload = renderWhitelistPage(db, guild.id, 1, interaction.user.id);
      return interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'bilgi') {
      const mentionable = interaction.options.getMentionable('hedef', true);
      const entries = db.getWhitelistForTarget(guild.id, mentionable.id);
      const usage = db.getUsageSummaryForTarget(guild.id, mentionable.id, 3600);
      const entryLines = entries.map(
        (e) =>
          `• \`${e.module}\` — Kota: ${e.quota_limit ? `${e.quota_limit}/${Math.round(e.quota_window_sec / 60)}dk` : 'Sınırsız'} — Bitiş: ${
            e.expires_at ? formatTimestamp(e.expires_at) : 'Kalıcı'
          }`
      );
      const usageLines = usage.map((u) => `• \`${u.module}\`: son 1 saatte **${u.cnt}** kullanım`);
      return interaction.reply({
        embeds: [
          createEmbed({
            title: 'ℹ️ Whitelist Bilgisi',
            color: COLORS.WHITELIST,
            fields: [
              { name: 'Hedef', value: `\`${mentionable.id}\``, inline: false },
              { name: 'Aktif Yetkiler', value: entryLines.length ? entryLines.join('\n') : 'Kayıt yok.', inline: false },
              { name: 'Anlık Kullanım (1 Saat)', value: usageLines.length ? usageLines.join('\n') : 'Kullanım yok.', inline: false },
            ],
          }),
        ],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'sifirla') {
      const mentionable = interaction.options.getMentionable('hedef', true);
      const res = db.resetWhitelist(guild.id, mentionable.id);
      const embed = createEmbed({
        title: '♻️ Whitelist Sıfırlandı',
        color: COLORS.WARN,
        description: `\`${mentionable.id}\` hedefinin **${res.removed}** yetki kaydı ve **${res.usageRemoved}** kota sayacı temizlendi.`,
      });
      await sendLog(guild, db, 'whitelist_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }
  }

  // ==================== /blacklist ====================
  if (cmd === 'blacklist') {
    if (sub === 'ekle') {
      const type = interaction.options.getString('tur', true);
      const rawTarget = interaction.options.getString('hedef', true);
      const reason = interaction.options.getString('sebep', true);
      const severity = interaction.options.getString('onem') || 'HIGH';
      const sureStr = interaction.options.getString('sure');
      const evidence = interaction.options.getString('kanit') || null;

      const targetId = type === 'USER' || type === 'BOT' ? safeIdExtract(rawTarget) : rawTarget.trim().toLowerCase();
      if ((type === 'USER' || type === 'BOT') && !/^\d{15,22}$/.test(targetId)) {
        return interaction.reply({ content: '❌ USER/BOT türü için geçerli bir Discord ID girin.', flags: MessageFlags.Ephemeral });
      }

      let expiresAt = null;
      if (sureStr) {
        try {
          const ms = parseDuration(sureStr);
          if (ms) expiresAt = Date.now() + ms;
        } catch (err) {
          return interaction.reply({ content: `❌ ${formatError(err)}`, flags: MessageFlags.Ephemeral });
        }
      }

      const record = db.addBlacklist({
        guildId: guild.id,
        targetId,
        type,
        reason,
        evidence,
        severity,
        expiresAt,
        addedBy: interaction.user.id,
      });

      let immediateAction = 'Kayıt aktif edildi.';
      if ((type === 'USER' || type === 'BOT') && !isOwner(targetId)) {
        const member = await guild.members.fetch(targetId).catch(() => null);
        if (member) {
          try {
            await member.ban({ reason: `[Vatan Blacklist #${record.id}] ${reason}` });
            immediateAction = 'Sunucuda bulundu ve anında BANLANDI.';
          } catch (err) {
            immediateAction = `Banlanamadı: ${formatError(err)}`;
          }
        }
      }

      const embed = createEmbed({
        title: `⛔ Blacklist Eklendi • #${record.id} (${type})`,
        color: COLORS.BLACKLIST,
        fields: [
          { name: 'Hedef', value: `\`${targetId}\``, inline: true },
          { name: 'Önem', value: severity, inline: true },
          { name: 'Süre', value: expiresAt ? formatTimestamp(expiresAt) : 'Kalıcı', inline: true },
          { name: 'Sebep', value: reason, inline: false },
          { name: 'Kanıt', value: evidence || '-', inline: false },
          { name: 'Anlık İşlem', value: immediateAction, inline: false },
        ],
      });
      await sendLog(guild, db, 'blacklist_log_id', embed, { critical: severity === 'CRITICAL' });
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'cikar') {
      const idOrTarget = interaction.options.getString('id_veya_hedef', true);
      const removed = db.removeBlacklist(guild.id, safeIdExtract(idOrTarget));
      if (!removed) {
        return interaction.reply({ content: 'ℹ️ Eşleşen kara liste kaydı bulunamadı.', flags: MessageFlags.Ephemeral });
      }
      const embed = createEmbed({
        title: `✅ Blacklist Kaydı Silindi • #${removed.id}`,
        color: COLORS.SUCCESS,
        description: `\`[${removed.type}]\` \`${removed.target_id}\` kara listeden çıkarıldı.`,
      });
      await sendLog(guild, db, 'blacklist_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'sorgula') {
      const target = safeIdExtract(interaction.options.getString('hedef', true));
      const rows = db.findBlacklist(guild.id, target);
      if (!rows.length) {
        return interaction.reply({ content: `✅ \`${target}\` için aktif kara liste kaydı bulunamadı.`, flags: MessageFlags.Ephemeral });
      }
      const desc = rows
        .map(
          (r) =>
            `**#${r.id}** \`[${r.type}]\` (${r.severity})\nSebep: ${r.reason}\nKanıt: ${r.evidence || '-'}\nBitiş: ${
              r.expires_at ? formatTimestamp(r.expires_at) : 'Kalıcı'
            }`
        )
        .join('\n\n');
      return interaction.reply({
        embeds: [createEmbed({ title: '🔍 Blacklist Sorgu Sonucu', description: desc, color: COLORS.BLACKLIST })],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'liste') {
      const type = interaction.options.getString('tur') || 'ALL';
      const payload = renderBlacklistPage(db, guild.id, type, 1, interaction.user.id);
      return interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'export') {
      const all = db.listBlacklist(guild.id);
      const buf = Buffer.from(JSON.stringify(all, null, 2), 'utf8');
      const file = new AttachmentBuilder(buf, { name: `vatan_blacklist_${Date.now()}.json` });
      return interaction.reply({
        content: `📦 Toplam **${all.length}** kara liste kaydı dışa aktarıldı.`,
        files: [file],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'import') {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const attachment = interaction.options.getAttachment('dosya', true);
      if (attachment.size > 2 * 1024 * 1024) {
        return interaction.editReply('❌ Dosya boyutu en fazla 2 MB olabilir.');
      }
      let parsed;
      try {
        const res = await fetch(attachment.url);
        const text = await res.text();
        parsed = JSON.parse(text);
      } catch (err) {
        return interaction.editReply(`❌ JSON okunamadı: ${formatError(err)}`);
      }
      const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.entries) ? parsed.entries : null;
      if (!list) {
        return interaction.editReply('❌ Geçersiz format. JSON bir dizi (`[...]`) olmalıdır.');
      }
      let added = 0;
      let skipped = 0;
      for (const item of list) {
        const type = String(item.type || '').toUpperCase();
        const targetId = String(item.target_id || item.targetId || '').trim();
        const reason = String(item.reason || 'Toplu import').slice(0, 500);
        const severity = SEVERITY_TYPES.includes(String(item.severity || '').toUpperCase())
          ? String(item.severity).toUpperCase()
          : 'HIGH';
        if (!BLACKLIST_TYPES.includes(type) || !targetId) {
          skipped++;
          continue;
        }
        db.addBlacklist({
          guildId: guild.id,
          targetId,
          type,
          reason,
          evidence: item.evidence || null,
          severity,
          expiresAt: item.expires_at ? Number(item.expires_at) : null,
          addedBy: interaction.user.id,
        });
        added++;
      }
      const embed = createEmbed({
        title: '📥 Blacklist Toplu İçe Aktarım Tamamlandı',
        color: COLORS.SUCCESS,
        description: `Eklenen/güncellenen: **${added}** • Atlanan: **${skipped}**`,
      });
      await sendLog(guild, db, 'blacklist_log_id', embed);
      return interaction.editReply({ embeds: [embed] });
    }

    if (sub === 'temizle') {
      const type = interaction.options.getString('tur', true);
      const count = db.clearBlacklist(guild.id, type);
      const embed = createEmbed({
        title: '🧹 Blacklist Temizlendi',
        color: COLORS.WARN,
        description: `Tür: \`${type}\` • Silinen kayıt: **${count}**`,
      });
      await sendLog(guild, db, 'blacklist_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }
  }

  // ==================== /guard ====================
  if (cmd === 'guard') {
    if (sub === 'durum') {
      const s = db.getSettings(guild.id);
      const stats24 = db.getIncidentStats(guild.id, 24);
      const modLines = Object.entries(s.modules).map(
        ([k, v]) => `${v.enabled ? '🟢' : '🔴'} \`${k}\` → **${v.punishment}**`
      );
      const half = Math.ceil(modLines.length / 2);
      const dashRow = new ActionRowBuilder().addComponents(
        new ButtonBuilder()
          .setCustomId('sec_panic_toggle')
          .setLabel(s.panic_active ? 'Panic Kapat' : 'Panic Aç')
          .setStyle(s.panic_active ? ButtonStyle.Success : ButtonStyle.Danger),
        new ButtonBuilder()
          .setCustomId('dash_backup')
          .setLabel('Hızlı Yedek Al')
          .setStyle(ButtonStyle.Primary),
        new ButtonBuilder()
          .setCustomId('dash_report')
          .setLabel('24s Tehdit Raporu')
          .setStyle(ButtonStyle.Secondary)
      );
      const embed = createEmbed({
        title: '🛡️ Vatan Roleplay Guard Sağlık Paneli',
        color: s.panic_active ? COLORS.CRITICAL : s.dry_run ? COLORS.WARN : COLORS.SUCCESS,
        fields: [
          { name: 'Panic / Lockdown', value: s.panic_active ? '🚨 **AKTİF**' : '✅ Kapalı', inline: true },
          { name: 'Test (Dry-Run)', value: s.dry_run ? '⚠️ **AÇIK**' : '✅ Kapalı', inline: true },
          { name: 'Ping / Uptime', value: `${guild.client.ws.ping}ms • ${formatDuration(guild.client.uptime)}`, inline: true },
          { name: 'Alt-Hesap / Raid', value: `${s.alt_account_days} gün (${s.alt_account_action})\n${s.raid_threshold} giriş/${s.raid_window_sec}sn`, inline: true },
          { name: 'Anti-Nuke Surge', value: `${s.antinuke_threshold} yıkım / ${s.antinuke_window_sec}sn`, inline: true },
          { name: 'Honeypot / Ekstra', value: `Tuzak: ${s.honeypot_channel_id ? `<#${s.honeypot_channel_id}>` : 'Kapalı'}\nGhostPing: ${s.ghost_ping_guard ? 'Açık' : 'Kapalı'} • Davet: ${s.invite_tracker ? 'Açık' : 'Kapalı'}`, inline: true },
          { name: 'Oto-Backup / Şifreleme', value: `Her ${s.backup_interval_min} dk • ${getEncryptionKey() ? '🔐 AES-256-GCM' : 'Standart JSON'}`, inline: true },
          { name: '24s Olay / Riskli Üye', value: `**${stats24.total}** olay • **${db.countRiskyUsers(guild.id, 40)}** riskli (40+)`, inline: true },
          { name: 'Genel Sayaçlar', value: `WL: ${db.listWhitelist(guild.id).length} • BL: ${db.listBlacklist(guild.id).length} • Jail: ${db.countJails(guild.id)} • Yedek: ${db.countBackups(guild.id)}`, inline: false },
          { name: 'Modüller (1/2)', value: modLines.slice(0, half).join('\n'), inline: true },
          { name: 'Modüller (2/2)', value: modLines.slice(half).join('\n'), inline: true },
        ],
      });
      return interaction.reply({ embeds: [embed], components: [dashRow], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'modul') {
      const modName = interaction.options.getString('ad', true);
      const state = interaction.options.getString('durum', true) === 'ac';
      const punishment = interaction.options.getString('ceza');
      const updated = db.setModuleConfig(guild.id, modName, state, punishment);
      const cfg = updated.modules[modName];
      const embed = createEmbed({
        title: '⚙️ Guard Modülü Güncellendi',
        color: COLORS.INFO,
        fields: [
          { name: 'Modül', value: `\`${modName}\``, inline: true },
          { name: 'Durum', value: cfg.enabled ? '🟢 Açık' : '🔴 Kapalı', inline: true },
          { name: 'Ceza Tipi', value: `**${cfg.punishment}**`, inline: true },
        ],
      });
      await sendLog(guild, db, 'guard_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'rol-geri-ver') {
      const user = interaction.options.getUser('uye', true);
      const member = await guild.members.fetch(user.id).catch(() => null);
      if (!member) {
        return interaction.reply({ content: '❌ Üye sunucuda bulunamadı.', flags: MessageFlags.Ephemeral });
      }
      const res = await restoreMemberRoles(guild, db, member, `Yönetici: ${interaction.user.tag}`);
      return interaction.reply({
        embeds: [
          createEmbed({
            title: res.ok ? '✅ Roller Geri Verildi' : 'ℹ️ Kayıt Bulunamadı',
            description: `<@${user.id}> — ${res.text}`,
            color: res.ok ? COLORS.SUCCESS : COLORS.WARN,
          }),
        ],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'test-modu') {
      const enable = interaction.options.getString('durum', true) === 'ac';
      db.updateSettings(guild.id, { dry_run: enable });
      const embed = createEmbed({
        title: enable ? '⚠️ Test (Dry-Run) Modu AÇILDI' : '✅ Test (Dry-Run) Modu KAPATILDI',
        description: enable
          ? 'Guard artık sadece log tutacak; **ceza uygulamayacak ve geri alma yapmayacak**.'
          : 'Guard tekrar tam koruma moduna geçti.',
        color: enable ? COLORS.WARN : COLORS.SUCCESS,
      });
      await sendLog(guild, db, 'guard_log_id', embed);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }
  }

  // ==================== /panic ====================
  if (cmd === 'panic') {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    if (sub === 'ac') {
      const reason = interaction.options.getString('sebep') || 'Owner tarafından manuel lockdown';
      const res = await activatePanic(guild, db, interaction.user.id, reason);
      return interaction.editReply(
        res.alreadyActive
          ? 'ℹ️ Panic modu zaten aktif.'
          : `🚨 Panic modu aktif edildi! **${res.lockedCount}** kanal kilitlendi.`
      );
    }
    if (sub === 'kapat') {
      const res = await deactivatePanic(guild, db, interaction.user.id);
      return interaction.editReply(
        res.notActive
          ? 'ℹ️ Panic modu zaten kapalı.'
          : `✅ Panic modu kapatıldı! **${res.restoredCount}** kanal izni geri yüklendi.`
      );
    }
  }

  // ==================== /backup ====================
  if (cmd === 'backup') {
    if (sub === 'al') {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const name = interaction.options.getString('isim');
      const snap = await captureGuildSnapshot(guild, db, {
        type: 'MANUAL',
        name,
        createdBy: interaction.user.id,
      });
      return interaction.editReply({
        embeds: [
          createEmbed({
            title: `💾 Manuel Yedek Oluşturuldu • #${snap.id}`,
            color: COLORS.BACKUP,
            fields: [
              { name: 'İsim', value: snap.name, inline: true },
              { name: 'Tür', value: snap.type, inline: true },
              { name: 'Kapsam', value: `${snap.roles.length} rol • ${snap.channels.length} kanal • ${Object.keys(snap.memberRoles).length} üye • ${snap.emojis.length} emoji`, inline: false },
            ],
          }),
        ],
      });
    }

    if (sub === 'liste') {
      const payload = renderBackupPage(db, guild.id, 1, interaction.user.id);
      return interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'bilgi') {
      const id = interaction.options.getInteger('id', true);
      const b = db.getBackup(guild.id, id);
      if (!b) return interaction.reply({ content: `❌ #${id} ID'li yedek bulunamadı.`, flags: MessageFlags.Ephemeral });
      return interaction.reply({
        embeds: [
          createEmbed({
            title: `💾 Yedek Bilgisi • #${b.id}`,
            color: COLORS.BACKUP,
            fields: [
              { name: 'İsim', value: b.name, inline: true },
              { name: 'Tür / Sabit', value: `${b.type} • ${b.pinned ? '📌 Sabitli' : 'Standart'}`, inline: true },
              { name: 'Tarih', value: formatTimestamp(b.created_at, 'F'), inline: true },
              { name: 'Roller', value: `${b.roles.length}`, inline: true },
              { name: 'Kanallar', value: `${b.channels.length}`, inline: true },
              { name: 'Üye Kayıtları', value: `${Object.keys(b.memberRoles).length}`, inline: true },
              { name: 'Emojiler', value: `${b.emojis.length}`, inline: true },
              { name: 'Dosya', value: b.file_path ? `\`${b.file_path}\`` : 'Sadece SQLite', inline: false },
            ],
          }),
        ],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'karsilastir') {
      const oldId = interaction.options.getInteger('eski_id', true);
      const newId = interaction.options.getInteger('yeni_id', true);
      const oldB = db.getBackup(guild.id, oldId);
      const newB = db.getBackup(guild.id, newId);
      if (!oldB || !newB) {
        return interaction.reply({ content: '❌ Belirtilen yedek ID\'lerinden biri veya ikisi bulunamadı.', flags: MessageFlags.Ephemeral });
      }
      const d = diffBackups(oldB, newB);
      const fmt = (arr) => (arr.length ? arr.slice(0, 15).map((x) => `• ${x}`).join('\n') : 'Değişiklik yok');
      return interaction.reply({
        embeds: [
          createEmbed({
            title: `📊 Yedek Karşılaştırma • #${oldId} → #${newId}`,
            color: COLORS.BACKUP,
            fields: [
              { name: `Eklenen Roller (${d.addedRoles.length})`, value: fmt(d.addedRoles), inline: true },
              { name: `Silinen Roller (${d.removedRoles.length})`, value: fmt(d.removedRoles), inline: true },
              { name: `Değişen Roller (${d.changedRoles.length})`, value: fmt(d.changedRoles), inline: false },
              { name: `Eklenen Kanallar (${d.addedChannels.length})`, value: fmt(d.addedChannels), inline: true },
              { name: `Silinen Kanallar (${d.removedChannels.length})`, value: fmt(d.removedChannels), inline: true },
              { name: `Değişen Kanallar (${d.changedChannels.length})`, value: fmt(d.changedChannels), inline: false },
              { name: `Emoji Farkı`, value: `+${d.addedEmojis.length} / -${d.removedEmojis.length}`, inline: true },
            ],
          }),
        ],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'yukle') {
      const id = interaction.options.getInteger('id', true);
      const mode = interaction.options.getString('mod', true);
      const target = interaction.options.getString('hedef');
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });

      let lastUpdate = 0;
      try {
        const result = await restoreBackup(guild, db, id, mode, target, async (msg) => {
          const now = Date.now();
          if (now - lastUpdate > 1500) {
            lastUpdate = now;
            await interaction.editReply({
              embeds: [createEmbed({ title: `⏳ Yedek Geri Yükleniyor (#${id} • ${mode})`, description: msg, color: COLORS.WARN })],
            });
          }
        });
        const st = result.stats;
        const doneEmbed = createEmbed({
          title: `✅ Geri Yükleme Tamamlandı • #${id} (${mode})`,
          color: COLORS.SUCCESS,
          fields: [
            { name: 'Roller', value: `${st.rolesRestored} başarılı / ${st.rolesFailed} hata`, inline: true },
            { name: 'Kategoriler', value: `${st.categoriesRestored}`, inline: true },
            { name: 'Kanallar', value: `${st.channelsRestored} başarılı / ${st.channelsFailed} hata`, inline: true },
            { name: 'İzin Overwrites', value: `${st.overwritesRestored}`, inline: true },
            { name: 'Atanan Üye Rolleri', value: `${st.memberRolesAssigned}`, inline: true },
          ],
        });
        await sendLog(guild, db, 'backup_log_id', doneEmbed, { critical: true });
        return interaction.editReply({ embeds: [doneEmbed] });
      } catch (err) {
        return interaction.editReply({
          embeds: [createEmbed({ title: '❌ Geri Yükleme Hatası', description: formatError(err), color: COLORS.CRITICAL })],
        });
      }
    }

    if (sub === 'sabitle') {
      const id = interaction.options.getInteger('id', true);
      const res = db.togglePinBackup(guild.id, id);
      if (!res) return interaction.reply({ content: `❌ #${id} ID'li yedek bulunamadı.`, flags: MessageFlags.Ephemeral });
      return interaction.reply({
        content: res.pinned
          ? `📌 Yedek **#${id}** sabitlendi (otomatik retention silmesinden korundu).`
          : `📍 Yedek **#${id}** sabitlemesi kaldırıldı.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'sil') {
      const id = interaction.options.getInteger('id', true);
      const deleted = db.deleteBackup(guild.id, id);
      if (!deleted) return interaction.reply({ content: `❌ #${id} ID'li yedek bulunamadı.`, flags: MessageFlags.Ephemeral });
      if (deleted.file_path && require('fs').existsSync(deleted.file_path)) {
        try { require('fs').unlinkSync(deleted.file_path); } catch {}
      }
      return interaction.reply({ content: `🗑️ Yedek **#${id}** (${deleted.name}) silindi.`, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'oto-ayar') {
      const min = interaction.options.getInteger('dakika', true);
      db.updateSettings(guild.id, { backup_interval_min: min });
      return interaction.reply({
        content: `⏱️ Otomatik backup aralığı **${min} dakika** olarak güncellendi.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'indir') {
      const id = interaction.options.getInteger('id', true);
      const b = db.getBackup(guild.id, id);
      if (!b) return interaction.reply({ content: `❌ #${id} ID'li yedek bulunamadı.`, flags: MessageFlags.Ephemeral });
      const payload = {
        id: b.id,
        guildId: b.guild_id,
        name: b.name,
        type: b.type,
        checksum: b.checksum,
        createdAt: b.created_at,
        createdBy: b.created_by,
        guildData: b.guildData,
        roles: b.roles,
        channels: b.channels,
        memberRoles: b.memberRoles,
        emojis: b.emojis,
      };
      const buf = Buffer.from(JSON.stringify(payload, null, 2), 'utf8');
      const file = new AttachmentBuilder(buf, { name: `vatan_backup_${b.id}.json` });
      return interaction.reply({
        content: `📦 Yedek **#${b.id}** (${b.name}) dışa aktarıldı. SHA-256: \`${b.checksum || 'yok'}\``,
        files: [file],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'butunluk') {
      const id = interaction.options.getInteger('id', true);
      const b = db.getBackup(guild.id, id);
      if (!b) return interaction.reply({ content: `❌ #${id} ID'li yedek bulunamadı.`, flags: MessageFlags.Ephemeral });
      const res = verifyBackupIntegrity(b);
      return interaction.reply({
        embeds: [
          createEmbed({
            title: res.ok ? `✅ Bütünlük Doğrulandı • Yedek #${id}` : `⚠️ Bütünlük Uyarısı • Yedek #${id}`,
            color: res.ok ? COLORS.SUCCESS : COLORS.CRITICAL,
            fields: [
              { name: 'SQLite Hash', value: res.checksumMatch ? '✅ Eşleşti' : '❌ Uyuşmazlık!', inline: true },
              { name: 'Disk Dosyası', value: res.diskStatus, inline: true },
              { name: 'SHA-256', value: `\`${res.computedDbChecksum}\``, inline: false },
            ],
          }),
        ],
        flags: MessageFlags.Ephemeral,
      });
    }
  }

  // ==================== /guvenlik ====================
  if (cmd === 'guvenlik') {
    if (sub === 'risk') {
      const user = interaction.options.getUser('uye', true);
      const risk = db.getRiskScore(guild.id, user.id);
      const events = db.getRecentSecurityEvents(guild.id, user.id, 6);
      const notes = db.getSecurityNotes(guild.id, user.id);
      const evLines = events.map((e) => `• \`[${e.category}]\` **+${e.points}** — ${e.details.slice(0, 70)} (${formatTimestamp(e.created_at)})`);
      const noteLines = notes.slice(0, 5).map((n) => `• **#${n.id}** (<@${n.author_id}>): ${n.note}`);
      return interaction.reply({
        embeds: [
          createEmbed({
            title: `📈 Risk & Güvenlik Profili • ${user.tag}`,
            color: risk.score >= 100 ? COLORS.CRITICAL : risk.score >= 40 ? COLORS.WARN : COLORS.INFO,
            fields: [
              { name: 'Risk Skoru', value: `**${risk.score}** puan • ${getRiskBadge(risk.score)}`, inline: true },
              { name: 'Toplam İhlal', value: `**${risk.strikes}**`, inline: true },
              { name: 'Son Sebep', value: risk.last_reason || '-', inline: false },
              { name: 'Son Güvenlik Olayları', value: evLines.length ? evLines.join('\n') : 'Kayıt yok.', inline: false },
              { name: 'Yönetici Notları', value: noteLines.length ? noteLines.join('\n') : 'Not yok.', inline: false },
            ],
          }),
        ],
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'risk-sifirla') {
      const user = interaction.options.getUser('uye', true);
      db.resetRiskScore(guild.id, user.id);
      return interaction.reply({
        content: `♻️ <@${user.id}> kullanıcısının risk skoru ve güvenlik olay geçmişi sıfırlandı.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'not-ekle') {
      const user = interaction.options.getUser('uye', true);
      const note = interaction.options.getString('not', true);
      const noteId = db.addSecurityNote(guild.id, user.id, note, interaction.user.id);
      return interaction.reply({
        content: `📝 <@${user.id}> için güvenlik notu **#${noteId}** eklendi.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'not-sil') {
      const id = interaction.options.getInteger('id', true);
      const deleted = db.deleteSecurityNote(guild.id, id);
      return interaction.reply({
        content: deleted ? `🗑️ Güvenlik notu **#${id}** silindi.` : `ℹ️ #${id} ID'li not bulunamadı.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'tehdit-raporu') {
      const hours = interaction.options.getInteger('saat') || 24;
      const embed = buildDailyDigestEmbed(guild, db, hours);
      return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
    }

    if (sub === 'olaylar') {
      const modFilter = (interaction.options.getString('modul') || 'ALL').toUpperCase();
      const payload = renderIncidentsPage(db, guild.id, modFilter, 1, interaction.user.id);
      return interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'tuzak-kur') {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const action = interaction.options.getString('aksiyon') || 'BAN';
      const settings = db.getSettings(guild.id);
      let ch = settings.honeypot_channel_id ? guild.channels.cache.get(settings.honeypot_channel_id) : null;
      if (!ch) {
        ch = await guild.channels.create({
          name: 'dogrulama-tuzak-yazmayin',
          type: ChannelType.GuildText,
          topic: '⚠️ DİKKAT: Bu kanal otomatik spam/raid botlarını yakalamak için tuzak kanaldır. Buraya mesaj atan hesaplar anında engellenir!',
          reason: 'Vatan Roleplay Guard Honeypot kurulumu',
        });
        await ch.send({
          embeds: [
            createEmbed({
              title: '⚠️ BU KANALA MESAJ YAZMAYIN!',
              description: 'Bu kanal **Vatan Roleplay Guard** tarafından otomatik spam, scam ve raid botlarını yakalamak için oluşturulmuş bir **Honeypot (Tuzak Kanal)**dır.\nBuraya mesaj gönderen her hesap otomatik olarak **' + action + '** işlemiyle engellenir.',
              color: COLORS.CRITICAL,
            }),
          ],
        }).catch(() => {});
      }
      db.updateSettings(guild.id, { honeypot_channel_id: ch.id, honeypot_action: action });
      return interaction.editReply(`🪤 Honeypot kanalı aktif: <#${ch.id}> • İşlem: **${action}**`);
    }

    if (sub === 'tuzak-kapat') {
      db.updateSettings(guild.id, { honeypot_channel_id: null });
      return interaction.reply({
        content: '✅ Honeypot (tuzak kanal) koruması devre dışı bırakıldı. (Kanalı dilerseniz manuel silebilirsiniz.)',
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'anti-nuke') {
      const limit = interaction.options.getInteger('limit', true);
      const windowSec = interaction.options.getInteger('pencere_sn', true);
      db.updateSettings(guild.id, { antinuke_threshold: limit, antinuke_window_sec: windowSec });
      return interaction.reply({
        content: `☢️ Anti-Nuke Surge eşiği güncellendi: **${limit} yıkıcı işlem / ${windowSec} saniye**.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'alt-ayar') {
      const days = interaction.options.getInteger('gun', true);
      const action = interaction.options.getString('aksiyon', true);
      db.updateSettings(guild.id, { alt_account_days: days, alt_account_action: action });
      return interaction.reply({
        content: `⚠️ Alt-hesap ayarları güncellendi: **${days} gün** • Aksiyon: **${action}**.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'raid-ayar') {
      const limit = interaction.options.getInteger('limit', true);
      const windowSec = interaction.options.getInteger('pencere_sn', true);
      db.updateSettings(guild.id, { raid_threshold: limit, raid_window_sec: windowSec });
      return interaction.reply({
        content: `🚨 Anti-Raid Join Flood eşiği güncellendi: **${limit} giriş / ${windowSec} saniye**.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'ghost-ping') {
      const enable = interaction.options.getString('durum', true) === 'ac';
      db.updateSettings(guild.id, { ghost_ping_guard: enable });
      return interaction.reply({
        content: `👻 Ghost Ping koruması **${enable ? 'AÇILDI' : 'KAPATILDI'}**.`,
        flags: MessageFlags.Ephemeral,
      });
    }

    if (sub === 'davet-takip') {
      const enable = interaction.options.getString('durum', true) === 'ac';
      db.updateSettings(guild.id, { invite_tracker: enable });
      return interaction.reply({
        content: `🔗 Davet takipçisi **${enable ? 'AÇILDI' : 'KAPATILDI'}**.`,
        flags: MessageFlags.Ephemeral,
      });
    }
  }
}

module.exports = {
  buildCommands,
  handleCommand,
  handleButtonInteraction,
};
