// Explain 
// plain English for what a bot typed and what it was after.
// Each rule is a pattern that matches part of a command and a short note about it.
// If nothing matches, the replay just doesn't add a note (better than guessing).

const Explain = (() => {
  // checked in order, a command can match more than one (bots chain things with ; and &&)
  const RULES = [
    //  "is this a trap?" tests. fake shells often get these wrong 
    [/check_[0-9a-f]{8,}|small_control/, 'prints a random marker and checks it comes back exactly right, a fake shell might mess it up'],
    [/\$\(\(\s*\d+\s*[+*-]\s*\d+\s*\)\)/, 'asks the shell to do maths, a real shell answers, a cheap fake one might not'],
    [/v=outer|v=inner/, 'tests if variables behave like a real shell, another honeypot check'],
    [/_filter_|\/proc\/self\/st/, 'reads its own process info, fake systems often have this missing or wrong'],
    [/printf '%s\\n' 'a b;\$\(\)'/, 'checks the shell handles quotes and special characters properly'],
    [/^echo [a-z0-9]{3,10}$/i, 'echoes a word back to check the shell responds at all'],
    [/set -- /, 'sets up arguments for a script, part of a shell test'],

    //  sizing up the machine 
    [/\buname\b/, 'asks for the OS, kernel version and CPU type, so it knows which malware build will run here'],
    [/\blspci\b|\blscpu\b|\/proc\/cpuinfo|\bnproc\b|nvidia-smi/, 'checks the hardware (CPU cores, graphics card), crypto miners want powerful machines'],
    [/\bfree\b|\/proc\/meminfo/, 'checks how much memory the machine has'],
    [/\bdf\b/, 'checks how much disk space there is'],
    [/\buptime\b/, 'checks how long the machine has been on, brand new machines can be a sign of a honeypot'],
    [/\bwhoami\b|\bid\b|\bw\b|\blast\b|\/etc\/passwd/, 'checks which user it is and who else uses the machine'],
    [/\bps\b|\btop\b/, 'lists running programs, often to spot competing malware or security tools'],
    [/\bls\b/, 'lists files'],
    [/\bbusybox\b/, 'checks for BusyBox, the mini toolkit on routers and cameras, many botnets target those'],

    //  getting a payload onto the box 
    [/\bwget\b|\bcurl\b|\btftp\b|\bftpget\b/, 'downloads a file from the attacker\'s server, usually the actual malware'],
    [/base64\s+-d|base64 --decode/, 'unpacks hidden code that was encoded to avoid being spotted'],
    [/chmod\s+(\+x|7)/, 'makes the downloaded file runnable'],
    [/(^|[;&|\s])\.\/[\w.-]+|\bsh\s+[\w./-]+\.sh/, 'runs the downloaded program'],
    [/xmrig|minerd|stratum\+tcp|monero/i, 'starts a crypto miner, using this machine\'s CPU to make money for the attacker'],

    // staying in 
    // chattr first, so 'chattr -ia .ssh' is explained as unlocking, not as the key itself
    [/\bchattr\b|\blockr\b/, 'unlocks or locks files so the real owner can\'t easily delete its key'],
    [/authorized_keys|ssh-rsa|ssh-ed25519|\.ssh/, 'plants its own SSH key so it can log back in later without a password'],
    [/\bcrontab\b|\/etc\/cron/, 'schedules itself to run again automatically'],
    [/\bpasswd\b|\bchpasswd\b/, 'changes the password to lock other attackers (and the owner) out'],

    // cleaning up 
    [/history -c|unset HISTFILE|HISTFILE=\/dev\/null/, 'wipes the command history to hide what it did'],
    [/\brm -rf\b/, 'deletes files, often old copies or other attackers\' stuff'],
    [/\bpkill\b|\bkillall\b|\bkill -9\b/, 'kills other programs, usually rival malware fighting over the same machine'],
    [/\biptables\b/, 'changes the firewall, sometimes to keep other attackers out'],
    [/^cd\b/, 'moves to a folder before doing the next thing'],
  ];

  // notes for one command (up to 2 so it stays readable)
  function line(cmd) {
    const notes = [];
    for (const [pattern, note] of RULES) {
      if (pattern.test(cmd) && !notes.includes(note)) notes.push(note);
      if (notes.length === 2) break;
    }
    return notes.join(', also ');
  }

  // one sentence on what the whole session was trying to do, based on its label
  const GOALS = {
    scan: 'Goal: just see if something answers on the SSH port. It knocked and left, probably adding me to a list for later.',
    brute_force: 'Goal: guess a working username and password. A lot of bots only collect logins and hand them off to another bot later.',
    recon: 'Goal: size up the machine (OS, CPU, users) so whoever runs the bot can decide what to put on it later.',
    honeypot_check: 'Goal: work out if this is a real server or a trap before doing anything that would give away their malware.',
    malware_drop: 'Goal: get its own program onto the machine and make it part of a botnet.',
    miner: 'Goal: use the machine\'s CPU to mine cryptocurrency for the attacker.',
  };

  function goal(a) {
    let text = GOALS[a.kind] || '';
    if (a.techniques.includes('T1098.004')) text += ' It also planted an SSH key as a back door.';
    if (a.files.length) text += ` It left ${a.files.length} file${a.files.length > 1 ? 's' : ''} behind, see the Malwaredex.`;
    return text;
  }

  return { line, goal };
})();