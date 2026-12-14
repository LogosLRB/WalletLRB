// LOGOS legacy password_strength.js, P0-1.4. The list is private to this module.
// Only new vaults are gated. Never transform a password before key derivation.
const COMMON_PASSWORDS = new Set([
  "password","123456","123456789","qwerty","abc123","password1","12345678",
  "password11","password12","password1234","password12345","password123456",
  "password!","password!!","password!1","password@","password#","password$",
  "111111","1234567","sunshine","qwerty123","iloveyou","admin","welcome",
  "monkey","login","abc123456","starwars","123123","dragon","passw0rd",
  "master","hello","freedom","whatever","qazwsx","trustno1","jordan23",
  "harley","robert","matthew","jordan","asshole","daniel","andrew",
  "lakers","andrea","buster","joshua","george","tigger","michelle",
  "love","sunshine1","princess","qwertyuiop","solo","letmein","welcome1",
  "shadow","pussy","fuckme","696969","mustang","qwerty1","superman",
  "michael","football","baseball","welcome123","hottie","loveme","zaq12wsx",
  "password12","password123","liverpool","football1","123qwe","111222",
  "asdfgh","asdfghjkl","asdf1234","asdf","ashley","bailey","passwords",
  "computer","amanda","summer","ginger","hammer","yankees","peanut",
  "chelsea","diamond","matrix","cookie","richard","fucker","orange",
  "merlin","midnight","hello123","hockey","dallas","calvin","changeme",
  "p@ssw0rd","p@ssword","passw0rd1","admin123","admin1","root","toor",
  "test","test123","testing","secret","secret1","secret123","login123",
  "zxcvbnm","zxcvbn","azerty","12345","1234","123","000000","00000",
  "qwertyu","asdfasdf","qwer1234","1q2w3e","1q2w3e4r","1q2w3e4r5t",
  "qweasd","qweasdzxc","poiuyt","mnbvcxz","1qaz2wsx","2wsx3edc",
  "trustno1!","letmein!","letmein1","letmein123","welcome!","welcome2",
  "welcome2024","welcome2025","welcome2026","admin@123","admin2024",
  "admin2025","admin2026","summer2024","summer2025","summer2026",
  "winter2024","winter2025","winter2026","spring2024","spring2025",
  "autumn2024","autumn2025","fall2024","fall2025","august2024","august2025",
  "july2024","july2025","june2024","june2025","jan2024","jan2025",
  "december2024","december2025","november2024","november2025",
  "october2024","october2025","sept2024","sept2025","feb2024","feb2025",
  "march2024","march2025","april2024","april2025","may2024","may2025",
  "company1","company123","company2024","company2025","companyabc",
  "logos","logos1","logos123","logoswallet","logoschain","logosblockchain",
  "lrb","lrb123","lrbwallet","crypto","crypto1","crypto123","cryptocurrency",
  "bitcoin","bitcoin1","bitcoin123","ethereum","ethereum1","ether","eth",
  "blockchain","blockchain1","wallet","wallet1","wallet123","mywallet",
  "mywallet1","savings","savings1","mysavings","mybitcoin","mycrypto",
  "satoshi","satoshi1","satoshi123","nakamoto","mining","mining1",
  "trust","trust1","trustme","trustme1","trustme123","memyselfandi",
  "iloveyou1","iloveyou2","iloveyou123","iluvu","iluvu123","iluveu",
  "starwars1","starwars123","starwars2","jedi","sith","yoda","skywalker",
  "thisismypassword","mypassword","mypassword1","mypassword123",
  "password!","password1!","password11","password22","password33",
  "passwords1","p@ssword1","p@ssw0rd1","p@ssword!","p@ssw0rd!","p@$$w0rd",
  "passw0rd!","passw0rd!!","passw0rd@","p@ssword@","admin@1","admin@123",
  "qwerty!","qwerty1!","qwerty12","qwerty123!","qwerty1234","12qwaszx",
  "qaz123","qazwsxedc","qazwsx123","123qaz","qwe123","qwe123!","qwe12345",
  "qweASD","QWEasd","QWEASD123","ZXCASD","zxcasdqwe","zxcdsa","zxcvb",
  "ABC123","ABC123!","abcd1234","abcd","abcdef","abcdef1","abcdefghi",
  "money","money1","money123","money$","cash","cash1","cash123","gold",
  "gold1","gold123","silver","silver1","silver123","trader","trader1",
  "investing","investor","investor1","banker","banker1","finance",
  "finance1","fortune","fortune1","stocks","stonks","wallstreet",
  "internet","internet1","internet123","network","network1","computer1",
  "computer123","macintosh","windows","windows1","windows10","windows11",
  "linux","linux1","ubuntu","ubuntu1","debian","fedora","opensuse",
  "android","iphone","iphone1","iphone123","ipad","macbook","macbook1",
  "samsung","galaxy","pixel","tablet","laptop","desktop",
]);

const sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789",
    "qwertyuiopasdfghjklzxcvbnm", "1qaz2wsx3edc4rfv5tgb6yhn7ujm"];

export function passwordError(pw) {
    if (typeof pw !== "string" || pw.length > 256 || Array.from(pw.trim()).length < 12)
        return "Выберите пароль от 12 до 256 символов.";
    if (/[\uD800-\uDFFF]/u.test(pw))
        return "Пароль содержит некорректный символ.";
    const text = pw.trim().normalize("NFKC").toLowerCase();
    if (new Set(text).size < 2 || /^\p{N}+$/u.test(text) || /^\p{L}+$/u.test(text))
        return "Не используйте одни буквы, одни цифры или повтор одного символа.";
    if (sequences.some(seq => seq.includes(text)) || COMMON_PASSWORDS.has(text))
        return "Выберите другой пароль. Такой пароль легко угадать.";
    return null;
}
