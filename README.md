# gravedigger

Looks up CVEs and public exploits for a product and version.

    gravedigger mod_ssl 2.8.4

Works offline once the index is downloaded. No API keys.


## Setup

You need Go (https://go.dev/dl) and make.

    git clone <this repo>
    cd gravedigger
    make build
    sudo make install

That puts `gravedigger` in /usr/local/bin. If you don't have sudo:

    make install PREFIX=~/.local

and make sure ~/.local/bin is in your PATH.

The first time you search it downloads the index. This takes a couple of
minutes and uses about 400 MB in ~/.gravedigger. After that searches are
instant.

To get new CVEs and exploits, run this every so often:

    gravedigger update

If you just want to give someone the tool, run `make release` and send them
the file for their OS from bin/release/. They don't need Go.


## Searching

    gravedigger samba 2.2.1a
    gravedigger apache 1.3.20
    gravedigger log4j
    gravedigger CVE-2003-0201
    gravedigger "Apache/1.3.20 mod_ssl/2.8.4 OpenSSL/0.9.6b"

The last one is a pasted server banner, it searches each product in it.

Options:

    -n 30    show 30 CVEs instead of 15 (0 = all)
    -x 10    show 10 GitHub PoCs per CVE instead of 5 (0 = all)
    -a       also list CVEs that have no public exploit
    -w       search the whole vendor, not just the product
    -j       JSON output
    -q       hide the banner


## Reading an exploit

Each result has an ID on the left, like EDB-764.

    gravedigger view EDB-764
    gravedigger get EDB-764

`view` opens it in the terminal, `get` just saves it. Both save to
~/.gravedigger/exploits. To use your own folder:

    gravedigger config exploits-dir ~/exploits

IDs look like this depending on the source:

    EDB-764                              Exploit-DB
    exploit/linux/samba/trans2open       Metasploit
    nuclei:CVE-2021-41773                Nuclei
    owner/repo                           GitHub


## How results are sorted

Most trusted first.

Exploits are ordered by where they come from:

    1. Exploit-DB, verified (shown with a tick)
    2. Metasploit
    3. Exploit-DB, not verified
    4. Nuclei
    5. GitHub

CVEs get a label saying how sure the match is:

    CONFIRMED             NVD and an exploit title both say your version is affected
    (NVD only)            NVD says so, no exploit title backs it up
    (title match only)    an exploit title says so, NVD doesn't
    (open-ended range)    matched something vague like "before 4.10"
    (all-versions entry)  NVD lists the product with no version

A dot next to an exploit means its title covers your version.
KNOWN EXPLOITED means the CVE is on the CISA KEV list.


## Things to know

- Nothing found doesn't mean there is no exploit.
- NVD's version data is wrong sometimes, mostly on old CVEs.
- GitHub PoCs are not checked by anyone and some are malware. Read the code
  first and only run it in a lab.
- gravedigger never runs anything it downloads.

Data comes from Exploit-DB, PoC-in-GitHub, Metasploit, Nuclei, NVD and CISA KEV.

Only use this on systems you are allowed to test.
