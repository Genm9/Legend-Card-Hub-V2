'use strict';
const crypto = require('crypto');
const { hashPassword } = require('./security');

const CARDS = [
  ['Charizard VMAX', 'Darkness Ablaze, near mint.', 3000, 'charizard-vmax.jpg'],
  ['Pikachu Illustrator', 'Legendary promo card. Collector grade.', 1000000, 'pikachu-illustrator.jpg'],
  ['Blastoise Base Set (1st edition)', 'Base Set 1st edition holo.', 8500, 'blastoise-base-set.jpg'],
  ['Venusaur Holo (1st edition)', 'Base Set 1st edition holo.', 7500, 'venusaur-holo.jpg'],
  ['Ancient Mew Promo', 'Movie promo card.', 90000, 'ancient-mew-promo.jpg'],
  ['Mega M Mewtwo EX', 'XY Break Through.', 3500, 'mega-m-mewtwo-ex.jpg'],
  ['Gyarados Shining (1st edition)', 'Neo Revelation 1st edition.', 9900, 'gyarados-shining.jpg'],
  ['Espeon V Alt Art', 'Evolving Skies alt art.', 21000, 'espeon-v-alt-art.jpg'],
  ['Snorlax Jungle Set (1st edition)', 'Jungle 1st edition holo.', 4500, 'snorlax-jungle-set.jpg']
];

const AUCTIONS = [
  ['Arceus VSTAR', 'Crown Zenith Galarian Gallery.', 2000, 'arceus-vstar.jpg', 34],
  ['Rayquaza Gold Star', 'EX Deoxys gold star.', 550000, 'rayquaza-gold-star.jpg', 159],
  ['Umbreon VMAX Alt Art', 'Evolving Skies alt art.', 140000, 'umbreon-vmax-alt-art.jpg', 72]
];

/** Creates the admin account and demo data the first time the database is empty. */
async function seedIfEmpty(db, config, log = console.log) {
  const now = Date.now();
  if (!db.prepare('SELECT 1 FROM users LIMIT 1').get()) {
    let adminPw = config.adminPassword;
    const generated = !adminPw;
    if (generated) adminPw = crypto.randomBytes(12).toString('base64url');
    const ins = db.prepare('INSERT INTO users (username,email,password_hash,role,created_at) VALUES (?,?,?,?,?)');
    // "!" can never verify, so this system account cannot be logged into.
    ins.run('hub_official', 'official@legendcardhub.invalid', '!', 'user', now);
    ins.run(config.adminUsername, `${config.adminUsername}@legendcardhub.invalid`, await hashPassword(adminPw), 'admin', now);
    if (generated && !config.quiet) {
      log(`\n[setup] Admin account created -> username: ${config.adminUsername}  password: ${adminPw}`);
      log('[setup] This password is shown ONCE. Set ADMIN_PASSWORD in .env to choose your own.\n');
    }
  }
  if (!db.prepare('SELECT 1 FROM cards LIMIT 1').get()) {
    const official = db.prepare("SELECT id FROM users WHERE username = 'hub_official'").get().id;
    const c = db.prepare('INSERT INTO cards (seller_id,name,description,price_cents,image,created_at) VALUES (?,?,?,?,?,?)');
    CARDS.forEach(([n, d, p, i], idx) => c.run(official, n, d, p, i, now - idx * 1000));
    const a = db.prepare('INSERT INTO auctions (seller_id,card_name,description,start_cents,image,ends_at,created_at) VALUES (?,?,?,?,?,?,?)');
    AUCTIONS.forEach(([n, d, s, i, h]) => a.run(official, n, d, s, i, now + h * 3600 * 1000, now));
  }
}

module.exports = { seedIfEmpty };
