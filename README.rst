Blocklister
===========

``Blocklister`` generates MikroTik Router OS compatible address-lists from
commonly known Internet Blocklists such as `iblocklist`_ and `DShield`_. The
lists are updated once every 2 days. ``Blocklister`` is heavily inspired by
`Joshaven Potter's blog post`_.

Currently supported lists
-------------------------

Here a list of currently supported lists. All of the original sources are linked
here.

* Ads - https://www.iblocklist.com/list?list=dgxtneitpuvgqqcpfulq
* Spyware - http://list.iblocklist.com/?list=bt_spyware
* Level1 - http://list.iblocklist.com/?list=ydxerpxkpcfqjaybcssw
* Level2 - http://list.iblocklist.com/?list=gyisgnzbhppbvsphucsw
* Level3 - http://list.iblocklist.com/?list=uwnukjqktoggdknzrhgh
* Edu - http://list.iblocklist.com/?list=imlmncgrkbnacgcwfjvh
* Proxy - http://list.iblocklist.com/?list=xoebmbyexwuiogmbyprb
* Badpeers - http://list.iblocklist.com/?list=cwworuawihqvocglcoss
* Microsoft - http://list.iblocklist.com/?list=xshktygkujudfnjfioro
* Spider - http://list.iblocklist.com/?list=mcvxsnihddgutbjfbghy
* Hijacked - http://list.iblocklist.com/?list=usrcshglbiilevmyfhse
* Dshield - http://list.iblocklist.com/?list=xpbqleszmajjesnzddhv
* Spamhausdrop - https://www.spamhaus.org/drop/drop.txt
* Blocklistde_All - http://lists.blocklist.de/lists/all.txt
* Blocklistde_Ssh - http://lists.blocklist.de/lists/ssh.txt
* Blocklistde_Mail - http://lists.blocklist.de/lists/mail.txt
* Blocklistde_Imap - http://lists.blocklist.de/lists/imap.txt
* Blocklistde_Apache - http://lists.blocklist.de/lists/apache.txt
* Blocklistde_Ftp - http://lists.blocklist.de/lists/ftp.txt
* Blocklistde_Strongips - http://lists.blocklist.de/lists/strongips.txt
* Ultimate Hosts Blacklist - https://hosts.ubuntu101.co.za/ips.list


Running with Docker
-------------------

``Blocklister`` is shipped as two Docker images that share a volume for the
downloaded lists:

* ``flazzarini/blocklister`` - the web application, served by `gunicorn`_ on
  port ``8000``
* ``flazzarini/blocklister-updater`` - a daemon that periodically downloads
  the blocklists into ``/lists``

Docker Compose
~~~~~~~~~~~~~~

The easiest way to run both containers is with `Docker Compose`_. Save the
following as ``compose.yaml``:

.. code-block:: yaml

    services:
      blocklister:
        image: flazzarini/blocklister:latest
        ports:
          - "8000:8000"
        volumes:
          - lists:/lists
        restart: unless-stopped

      updater:
        image: flazzarini/blocklister-updater:latest
        volumes:
          - lists:/lists
        restart: unless-stopped

    volumes:
      lists:

Then start it with:

.. code-block:: bash

    docker compose up -d

Once the updater has downloaded the lists (this can take a few minutes on the
first start), open http://localhost:8000/ to see the available lists.

Plain Docker
~~~~~~~~~~~~

If you prefer not to use Compose:

.. code-block:: bash

    docker volume create blocklister-lists
    docker run -d --name blocklister-updater \
        -v blocklister-lists:/lists \
        flazzarini/blocklister-updater:latest
    docker run -d --name blocklister -p 8000:8000 \
        -v blocklister-lists:/lists \
        flazzarini/blocklister:latest


Usage
-----

Each list is available under its lowercase name, e.g.
http://localhost:8000/spamhausdrop. The response is a MikroTik script which
can be imported with ``/tool fetch`` and ``/import``. The following query
parameters are supported:

================ ===========================================================
 Parameter        Description
================ ===========================================================
listname          Name of the address-list on the router
comment           Comment added to each address-list entry
cidr              Return IPs in CIDR notation instead of ranges
================ ===========================================================

Multiple lists can be combined into one address-list with ``/multilist``,
which is rate-limited to 10 requests per day::

    http://localhost:8000/multilist?blocklists=spamhausdrop,dshield&listname=blocklist

The changelog is available at ``/changelog``.


Configuration
-------------

Both images ship with a default configuration at
``/etc/blocklister/blocklister.conf``. To change it, mount your own file over
it in **both** containers:

.. code-block:: yaml

    volumes:
      - ./blocklister.conf:/etc/blocklister/blocklister.conf:ro

The following options are available:

================ ===========================================================
 Parameter        Description
================ ===========================================================
store             Disk location to be used for storage (keep ``/lists/``)
update_interval   Update interval for Updater Daemon (in seconds)
refresh_list      Refresh lists after x days (in days)
whitelist_ips     IPs exempt from rate limiting (one per line)
deduplicate       Summarize sequential IPs into ranges
log_level         Log level for blocklister itself (default ``INFO``)
================ ===========================================================

The log level can also be set with the ``BLOCKLISTER_LOG_LEVEL`` environment
variable, which takes precedence over the config file. Third-party libraries
always log at ``WARNING`` or above.

.. code-block:: ini

    [blocklister]
    store = /lists/
    update_interval = 120
    refresh_list = 2
    whitelist_ips = 127.0.0.1
        192.168.0.1
    deduplicate = true
    log_level = INFO


Development
-----------

Development uses `uv`_ and `Task`_ with Python 3.14:

.. code-block:: bash

    task develop        # create the virtual environment
    task test           # run the test suite
    task run-dev        # run the Flask development server
    task docker-build   # build both Docker images


Issues or Requests
------------------

For issues and requests please use the issue tracker on `github`_ or `email
me`_.


.. _iblocklist: https://www.iblocklist.com
.. _DShield: http://feeds.dshield.org/block.txt
.. _Joshaven Potter's blog post: http://joshaven.com/resources/tricks/mikrotik-automatically-updated-address-list
.. _gunicorn: https://gunicorn.org
.. _Docker Compose: https://docs.docker.com/compose/
.. _uv: https://docs.astral.sh/uv/
.. _Task: https://taskfile.dev
.. _github: https://github.com/flazzarini/blocklister/issues
.. _email me: mailto:flazzarini@gmail.com
