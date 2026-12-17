import logging
import time
from threading import Thread
from datetime import timedelta

from blocklister.models import Blocklist
from blocklister.config import Config
from blocklister.exc import FetcherException
from blocklister.log import setup_logging

LOG = logging.getLogger(__name__)


class Updater(Thread):
    def __init__(self, config=Config()):
        Thread.__init__(self)
        self.config = config
        self.store = self.config.get(
            'blocklister', 'store', default="/tmp")
        self.interval = self.config.get_int(
            'blocklister', 'update_interval', default=120)
        self.refresh_list = self.config.get_int(
            'blocklister', 'refresh_list', default=2)

    def run(self):
        LOG.info("Start Blocklister-Updater")

        instances = []
        for subcls in Blocklist.__subclasses__():
            instances.append(subcls(
                self.store,
                refresh_list=timedelta(days=self.refresh_list)))

        while True:
            for instance in instances:
                try:
                    if instance.fetcher.needs_update:
                        LOG.info(
                            "Updating Blocklister list {}".format(
                                instance.__class__.__name__))
                        instance.fetcher.update()
                except FetcherException as exc:
                    LOG.error(exc)
            time.sleep(self.interval)


def run():
    config = Config()
    setup_logging(config)
    u = Updater(config)
    u.run()

if __name__ == "__main__":
    run()
