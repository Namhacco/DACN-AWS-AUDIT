"""Co che khoa repository Baseline tren Windows."""

import errno
import math
import msvcrt
import os
import threading
import time

from pathlib import Path
from contextlib import contextmanager


class RepositoryLockError(RuntimeError):
    """Loi co che khoa repository."""


class RepositoryLockTimeout(RepositoryLockError):
    """Het thoi gian cho khoa repository."""


class _RepositoryState:

    def __init__(self):

        self.thread_lock = threading.RLock()
        self.depth = 0
        self.owner = None
        self.file = None


_REGISTRY = {}
_REGISTRY_LOCK = threading.Lock()


def _validate_timeout(timeout):

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
        or timeout > 300
    ):

        raise RepositoryLockError(
            "Timeout must be between 0 and 300 seconds"
        )

    return float(timeout)


def _resolve_repository(storage_dir):

    if not isinstance(storage_dir, (str, os.PathLike)):

        raise RepositoryLockError(
            "Invalid repository path"
        )

    if isinstance(storage_dir, str) and not storage_dir.strip():

        raise RepositoryLockError(
            "Empty repository path"
        )

    try:

        path = Path(storage_dir)

        if path.is_symlink():

            raise RepositoryLockError(
                "Repository symlink is not allowed"
            )

        repository = path.resolve(strict=True)

    except (OSError, RuntimeError, ValueError) as exc:

        raise RepositoryLockError(
            "Cannot resolve repository"
        ) from exc

    if not repository.is_dir():

        raise RepositoryLockError(
            "Repository must be a directory"
        )

    if repository == repository.parent:

        raise RepositoryLockError(
            "Filesystem root is not a repository"
        )

    return repository


def get_repository_lock_path(storage_dir):

    repository = _resolve_repository(storage_dir)

    path = repository.parent / (
        "." + repository.name + ".repository.lock"
    )

    if path.is_symlink():

        raise RepositoryLockError(
            "Lock file symlink is not allowed"
        )

    if path.exists() and not path.is_file():

        raise RepositoryLockError(
            "Invalid lock file type"
        )

    return path


def _get_state(repository):

    key = os.path.normcase(str(repository))

    with _REGISTRY_LOCK:

        if key not in _REGISTRY:

            _REGISTRY[key] = _RepositoryState()

        return _REGISTRY[key]


def _open_lock_file(path):

    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_BINARY
        | os.O_NOINHERIT
    )

    try:

        descriptor = os.open(path, flags, 0o600)

    except OSError as exc:

        raise RepositoryLockError(
            "Cannot open repository lock file"
        ) from exc

    try:

        return os.fdopen(
            descriptor,
            "r+b",
            buffering=0
        )

    except BaseException:

        os.close(descriptor)
        raise


def _acquire_file_lock(file, deadline):

    retry_errors = {
        errno.EACCES,
        errno.EAGAIN,
        errno.EDEADLK
    }

    while True:

        if time.monotonic() >= deadline:

            raise RepositoryLockTimeout(
                "Repository file lock timed out"
            )

        try:

            # Khoa byte dau tien, ke ca file rong.
            # Windows cho phep khoa vuot qua EOF.

            file.seek(0)

            msvcrt.locking(
                file.fileno(),
                msvcrt.LK_NBLCK,
                1
            )

            return

        except OSError as exc:

            if exc.errno not in retry_errors:

                raise RepositoryLockError(
                    "Repository file lock failed"
                ) from exc

            remaining = deadline - time.monotonic()

            if remaining <= 0:

                raise RepositoryLockTimeout(
                    "Repository file lock timed out"
                ) from exc

            time.sleep(min(0.05, remaining))


def _release_file_lock(file):

    try:

        file.seek(0)

        msvcrt.locking(
            file.fileno(),
            msvcrt.LK_UNLCK,
            1
        )

    finally:

        file.close()


@contextmanager
def repository_lock(storage_dir, timeout=30.0):

    # Dung chung mot deadline cho thread va file lock.

    timeout = _validate_timeout(timeout)
    deadline = time.monotonic() + timeout

    repository = _resolve_repository(storage_dir)
    path = get_repository_lock_path(repository)

    state = _get_state(repository)

    remaining = deadline - time.monotonic()

    if remaining <= 0:

        raise RepositoryLockTimeout(
            "Repository lock deadline exceeded"
        )

    acquired = state.thread_lock.acquire(
        timeout=remaining
    )

    if not acquired:

        raise RepositoryLockTimeout(
            "Repository thread lock timed out"
        )

    entered = False

    try:

        current_thread = threading.get_ident()

        if state.depth > 0:

            # Cung thread co the goi khoa long nhau.

            if (
                state.owner != current_thread
                or state.file is None
            ):

                raise RepositoryLockError(
                    "Invalid repository lock state"
                )

            state.depth += 1
            entered = True

        else:

            file = _open_lock_file(path)

            try:

                _acquire_file_lock(
                    file,
                    deadline
                )

            except BaseException:

                file.close()
                raise

            state.file = file
            state.owner = current_thread
            state.depth = 1
            entered = True

        yield repository

    finally:

        try:

            if entered:

                state.depth -= 1

                if state.depth == 0:

                    file = state.file

                    state.file = None
                    state.owner = None

                    if file is not None:

                        _release_file_lock(file)

        finally:

            state.thread_lock.release()


# Khong xoa lock file sau khi giai phong.
# Khong tu dong sua Baseline.
# Khong ket noi AWS hoac SQL Server.
