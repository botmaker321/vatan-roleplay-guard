require('dotenv').config();
const {
  Client,
  GatewayIntentBits,
  Partials,
  REST,
  Routes,
  Events,
  ActivityType,
  MessageFlags,
} = require('discord.js');
const { GuardDatabase } = require('./database');
const { formatError, getOwnerIds } = require('./utils');
const { startSchedulers, getEncryptionKey } = require('./backup');
const { initInviteCache } = require('./security');
const { registerGuards } = require('./guards');
const { buildCommands, handleCommand, handleButtonInteraction } = require('./commands');

const TOKEN = (process.env.TOKEN || '').trim();
const CLIENT_ID = (process.env.CLIENT_ID || '').trim();
const GUILD_ID = (process.env.GUILD_ID || '').trim();
const OWNER_IDS = getOwnerIds();

if (!TOKEN || !CLIENT_ID || !GUILD_ID) {
  console.error('[FATAL] .env dosyasında TOKEN, CLIENT_ID ve GUILD_ID zorunludur!');
  process.exit(1);
}

if (OWNER_IDS.length === 0) {
  console.warn('[UYARI] OWNER_IDS boş görünüyor! En az bir Root Owner ID tanımlayın.');
}

const db = new GuardDatabase(process.env.DB_PATH);

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildEmojisAndStickers,
    GatewayIntentBits.GuildWebhooks,
    GatewayIntentBits.GuildInvites,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
    GatewayIntentBits.DirectMessages,
  ],
  partials: [Partials.Channel, Partials.Message, Partials.GuildMember, Partials.User],
});

// Rate-limit ve dayanıklılık
client.rest.on('rateLimited', (info) => {
  console.warn(`[RateLimit] Rota: ${info.route} | Bekleme: ${info.timeToReset}ms | Global: ${info.global}`);
});

process.on('unhandledRejection', (reason) => {
  console.error('[UnhandledRejection]', reason);
});

process.on('uncaughtException', (err) => {
  console.error('[UncaughtException]', err);
});

async function registerSlashCommands() {
  const commands = buildCommands().map((cmd) => cmd.toJSON());
  const rest = new REST({ version: '10' }).setToken(TOKEN);
  await rest.put(Routes.applicationGuildCommands(CLIENT_ID, GUILD_ID), { body: commands });
  console.log(`[Slash] ${commands.length} komut ${GUILD_ID} sunucusuna başarıyla kaydedildi.`);
}

client.once(Events.ClientReady, async (readyClient) => {
  console.log('====================================================');
  console.log(`  VATAN ROLEPLAY GUARD AKTIF`);
  console.log(`  Bot: ${readyClient.user.tag} (${readyClient.user.id})`);
  console.log(`  Sunucu ID: ${GUILD_ID}`);
  console.log(`  Root Owners: ${OWNER_IDS.join(', ') || 'Tanımsız'}`);
  console.log(`  Veritabanı: ${db.dbPath}`);
  console.log('====================================================');

  readyClient.user.setPresence({
    activities: [{ name: 'Vatan Roleplay 🛡️ Guard', type: ActivityType.Watching }],
    status: 'dnd',
  });

  try {
    await registerSlashCommands();
  } catch (err) {
    console.error('[Slash] Otomatik komut kaydı başarısız:', formatError(err));
  }

  for (const [, guild] of readyClient.guilds.cache) {
    const invCount = await initInviteCache(guild);
    console.log(`[InviteTracker] ${guild.name}: ${invCount} davet önbelleğe alındı.`);
  }
  console.log(`[Backup] Disk şifreleme: ${getEncryptionKey() ? 'AES-256-GCM AKTİF' : 'Kapalı (BACKUP_SECRET tanımsız)'}`);

  startSchedulers(readyClient, db);
});

client.on(Events.InteractionCreate, async (interaction) => {
  try {
    if (interaction.isChatInputCommand()) {
      await handleCommand(interaction, db);
    } else if (interaction.isButton()) {
      await handleButtonInteraction(interaction, db);
    }
  } catch (err) {
    console.error('[Interaction] Hata:', formatError(err));
    const replyPayload = {
      content: `❌ İşlem sırasında hata oluştu: ${formatError(err)}`,
      flags: MessageFlags.Ephemeral,
    };
    if (interaction.deferred || interaction.replied) {
      await interaction.editReply({ content: replyPayload.content }).catch(() => {});
    } else {
      await interaction.reply(replyPayload).catch(() => {});
    }
  }
});

registerGuards(client, db);

const shutdown = (signal) => {
  console.log(`[Kapatma] ${signal} alındı, SQLite bağlantısı kapatılıyor...`);
  try {
    db.close();
  } catch {}
  client.destroy();
  process.exit(0);
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

client.login(TOKEN).catch((err) => {
  console.error('[FATAL] Discord giriş hatası:', formatError(err));
  process.exit(1);
});
