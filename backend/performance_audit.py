import functools

import inspect

import logging

import os

import sys

import threading

import time



LOGGER_NAME = "performance_audit"

_CONFIG_LOCK = threading.Lock()

_CONFIGURED_TARGET = None



class SafeStreamHandler(logging.StreamHandler):

    def emit(self, record):

        try:

            super().emit(record)

        except (OSError, ValueError):

            pass


    def flush(self):

        try:

            super().flush()

        except (OSError, ValueError):

            pass



def configure_performance_audit(base_dir):

    global _CONFIGURED_TARGET


    log_path = os.path.abspath(os.path.join(base_dir, "performance_audit.log"))

    logger = logging.getLogger(LOGGER_NAME)


    with _CONFIG_LOCK:

        if _CONFIGURED_TARGET == log_path and logger.handlers:

            return logger


        logger.setLevel(logging.INFO)

        logger.propagate = False


        for handler in list(logger.handlers):

            logger.removeHandler(handler)

            handler.close()


        formatter = logging.Formatter("%(asctime)s | %(message)s")


        file_handler = logging.FileHandler(log_path, encoding="utf-8")

        file_handler.setFormatter(formatter)


        stream = getattr(sys, "__stdout__", None) or sys.stdout

        stream_handler = SafeStreamHandler(stream)

        stream_handler.setFormatter(formatter)


        logger.addHandler(file_handler)

        logger.addHandler(stream_handler)

        _CONFIGURED_TARGET = log_path


    logger.info("performance audit logging active -> %s", log_path)

    return logger



def audit_event(message, level="info"):

    logger = logging.getLogger(LOGGER_NAME)

    log_method = getattr(logger, level, logger.info)

    log_method(message)



def audit_performance(name=None):

    def decorator(func):

        func_name = name or func.__name__


        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)

            async def async_wrapper(*args, **kwargs):

                start = time.perf_counter()

                try:

                    return await func(*args, **kwargs)

                finally:

                    elapsed_ms = int(round((time.perf_counter() - start) * 1000))

                    audit_event(f"{func_name} executed in {elapsed_ms}ms")


            return async_wrapper


        @functools.wraps(func)

        def sync_wrapper(*args, **kwargs):

            start = time.perf_counter()

            try:

                return func(*args, **kwargs)

            finally:

                elapsed_ms = int(round((time.perf_counter() - start) * 1000))

                audit_event(f"{func_name} executed in {elapsed_ms}ms")


        return sync_wrapper


    return decorator

