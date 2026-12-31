/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "module.h"

#include "branding.h"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "crypto/crypto.h"
#include "tectrosigner/secret.h"
#include "tectrosigner/transport.h"
#include "tectrosigner/version.h"

namespace tectrosigner {
namespace pkcs11 {
namespace {

using Clock = std::chrono::steady_clock;

constexpr CK_ULONG kMaxRandomRequest = 16u * 1024u * 1024u;
constexpr auto kInfoMaxAge = std::chrono::seconds(2);
constexpr int64_t kScanMaxAgeMs = 200;

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
}

template <size_t N>
void pad(CK_UTF8CHAR (&dst)[N], const std::string &s) {
    std::memset(dst, ' ', N);
    std::memcpy(dst, s.data(), std::min(N, s.size()));
}

std::string lower(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

}  // namespace

Module::Module(std::unique_ptr<DeviceProvider> provider, Config config)
    : provider_(std::move(provider)), config_(std::move(config)) {
    log_set_path(config_.log_path);
    for (const std::string &p : config_.problems) {
        log_line("configuration: " + p);
    }
    std::vector<std::string> problems;
    for (const PublicKeyFile &k : config_.load_keys(problems)) {
        keys_.emplace(k.serial(), k);
    }
    for (const std::string &p : problems) {
        log_line("key files: " + p);
    }
    last_key_load_ = Clock::now();
    scan(false);
}

Module::~Module() {
    shutdown();
}

void Module::shutdown() {
    std::vector<std::shared_ptr<Token>> tokens;
    {
        std::unique_lock<std::mutex> lock(mu_);
        finalized_ = true;
        cv_.notify_all();
        cv_.wait(lock, [&] { return waiters_ == 0; });
        sessions_.clear();
        tokens = tokens_;
    }
    for (const std::shared_ptr<Token> &t : tokens) {
        std::lock_guard<std::mutex> lock(t->dev_mu);
        close_connection_locked(*t);
    }
}

/* ---- the devices ---- */

void Module::scan(bool events) {
    std::vector<UsbDevice> devices;
    if (!read_devices(devices)) {
        return;
    }
    const std::vector<PublicKeyFile> fresh = reload_keys_if_missing(devices);

    std::lock_guard<std::mutex> lock(mu_);
    for (const PublicKeyFile &k : fresh) {
        keys_.emplace(k.serial(), k);
    }
    add_tokens_locked(devices);
    if (update_presence_locked(devices, events)) {
        cv_.notify_all();
    }
}

/* The devices that are plugged in, with their serials in lower case. False when the list cannot be read. */
bool Module::read_devices(std::vector<UsbDevice> &devices) {
    try {
        devices = provider_->list_devices();
    } catch (const std::exception &e) {
        log_line(std::string("cannot list the devices: ") + e.what());
        return false;
    }
    for (UsbDevice &d : devices) {
        d.serial = lower(d.serial);
    }
    /* a model that this module does not know (a newer firmware major version) is not shown */
    for (const UsbDevice &d : devices) {
        bool first = false;
        if (d.firmware_known && d.product.empty()) {
            std::lock_guard<std::mutex> lock(unknown_mu_);
            first = unknown_model_logged_.insert(d.serial).second;
        }
        if (first) {
            log_line("device " + d.serial + " is a TectroSigner model (firmware " + std::to_string(d.firmware_major) +
                     "." + std::to_string(d.firmware_minor) +
                     ") that needs a newer version of this module, it is not shown");
        }
    }
    devices.erase(std::remove_if(devices.begin(), devices.end(),
                                 [](const UsbDevice &d) { return d.firmware_known && d.product.empty(); }),
                  devices.end());
    last_scan_ms_ = now_ms();
    return true;
}

/* A device without a key file: reads the key files again, at most once a second. */
std::vector<PublicKeyFile> Module::reload_keys_if_missing(const std::vector<UsbDevice> &devices) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        bool missing = false;
        for (const UsbDevice &d : devices) {
            if (!d.port.empty() && keys_.find(d.serial) == keys_.end()) {
                missing = true;
            }
        }
        if (!missing || Clock::now() - last_key_load_ <= std::chrono::seconds(1)) {
            return {};
        }
        last_key_load_ = Clock::now();
    }
    std::vector<std::string> problems;
    std::vector<PublicKeyFile> fresh = config_.load_keys(problems);
    for (const std::string &p : problems) {
        log_line("key files: " + p);
    }
    return fresh;
}

/* A token for every device with a key file that has none yet. Slot numbers follow the order of the serials. */
void Module::add_tokens_locked(const std::vector<UsbDevice> &devices) {
    std::vector<std::string> new_serials;
    for (const UsbDevice &d : devices) {
        if (keys_.find(d.serial) == keys_.end()) {
            if (!d.port.empty() && unkeyed_logged_.insert(d.serial).second) {
                log_line("device " + d.serial + " has no key file, it is not shown");
            }
            continue;
        }
        unkeyed_logged_.erase(d.serial);
        const bool known = std::any_of(tokens_.begin(), tokens_.end(),
                                       [&](const std::shared_ptr<Token> &t) { return t->serial == d.serial; });
        if (!known && std::find(new_serials.begin(), new_serials.end(), d.serial) == new_serials.end()) {
            new_serials.push_back(d.serial);
        }
    }
    std::sort(new_serials.begin(), new_serials.end());
    for (const std::string &serial : new_serials) {
        tokens_.push_back(std::make_shared<Token>(static_cast<CK_SLOT_ID>(tokens_.size() + 1), keys_.at(serial)));
    }
}

/* Sets which tokens are present and where. With events, a change is kept for C_WaitForSlotEvent. Returns true when
 * there is a change. */
bool Module::update_presence_locked(const std::vector<UsbDevice> &devices, bool events) {
    bool changed = false;
    for (const std::shared_ptr<Token> &t : tokens_) {
        bool now_present = false;
        std::string port;
        for (const UsbDevice &d : devices) {
            if (d.serial == t->serial && !d.port.empty()) {
                now_present = true;
                port = d.port;
                break;
            }
        }
        const bool was = t->present.load();
        if (now_present) {
            t->port = port;
        }
        t->present = now_present;
        if (events && was != now_present) {
            t->event_pending = true;
            changed = true;
        }
    }
    return changed;
}

void Module::scan_if_stale() {
    if (now_ms() - last_scan_ms_.load() >= kScanMaxAgeMs) {
        scan(true);
    }
}

std::shared_ptr<Token> Module::find_token(CK_SLOT_ID id) {
    std::lock_guard<std::mutex> lock(mu_);
    for (const std::shared_ptr<Token> &t : tokens_) {
        if (t->id == id) {
            return t;
        }
    }
    return nullptr;
}

CK_RV Module::map_status(int status, Token &t) {
    switch (status) {
        case 31:
            return CKR_PIN_INCORRECT;
        case 32:
            return CKR_PIN_LOCKED;
        case 33:
            return CKR_ARGUMENTS_BAD;
        case 36: /* the device lost the login (a new session was opened after an error), so the token has none */
            t.logged_in = false;
            t.login_epoch++;
            return CKR_USER_NOT_LOGGED_IN;
        case 37:
        case 38:
        case 39:
        case 40:
            return CKR_KEY_HANDLE_INVALID;
        case 41:
        case 42:
        case 43:
        case 44:
        case 45:
        case 46:
            t.error_state = true;
            return CKR_DEVICE_ERROR;
        default:
            return CKR_DEVICE_ERROR;
    }
}

/* The connection of a token. All of these are called with dev_mu held. */

void Module::close_connection_locked(Token &t) {
    {
        std::lock_guard<std::mutex> lock(t.obj_mu);
        t.objects.clear();
    }
    t.login_epoch++;
    if (t.device && t.logged_in && !abandoned_) {
        try {
            t.device->logout();
        } catch (...) {
        }
    }
    t.device.reset();
    t.transport.reset();
    t.logged_in = false;
    t.sessions = 0;
}

void Module::drop_connection_locked(Token &t, CK_RV why) {
    {
        std::lock_guard<std::mutex> lock(t.obj_mu);
        t.objects.clear();
    }
    t.login_epoch++;
    t.device.reset();
    t.transport.reset();
    t.logged_in = false;
    t.sessions = 0;
    t.lost_rv = why;
    t.generation++;
}

CK_RV Module::connect_locked(Token &t, const std::string &port) {
    try {
        std::unique_ptr<Transport> transport = provider_->open_transport(port);
        std::unique_ptr<Device> device = Device::open(*transport, t.key);
        const DeviceInfo info = device->info();
        if (info.serial != t.serial) {
            log_line("the device at " + port + " answers with the serial " + info.serial + ", not " + t.serial);
            return CKR_DEVICE_ERROR;
        }
        {
            std::lock_guard<std::mutex> lock(t.info_mu);
            t.info = info;
            t.info_valid = true;
            t.info_time = Clock::now();
        }
        t.transport = std::move(transport);
        t.device = std::move(device);
        t.logged_in = false;
        return CKR_OK;
    } catch (const PortBusyError &e) {
        log_line(std::string("port busy: ") + e.what());
        return CKR_DEVICE_ERROR;
    } catch (const IoError &e) {
        log_line(std::string("cannot open the port: ") + e.what());
        return CKR_DEVICE_ERROR;
    } catch (const Error &e) {
        log_line(std::string("the device did not accept a session: ") + e.what());
        return CKR_DEVICE_ERROR;
    }
}

CK_RV Module::use_device(const std::shared_ptr<Session> &s, const std::function<CK_RV(Device &, Token &)> &f) {
    Token &t = *s->token;
    std::lock_guard<std::mutex> lock(t.dev_mu);
    if (s->generation != t.generation.load()) {
        return t.lost_rv.load();
    }
    if (!t.present.load()) {
        drop_connection_locked(t, CKR_DEVICE_REMOVED);
        return CKR_DEVICE_REMOVED;
    }
    if (!t.device) {
        return CKR_DEVICE_REMOVED;
    }
    try {
        return f(*t.device, t);
    } catch (const IoError &e) {
        log_line(std::string("the port failed: ") + e.what());
        drop_connection_locked(t, CKR_DEVICE_REMOVED);
        return CKR_DEVICE_REMOVED;
    } catch (const Error &e) {
        if (e.kind() == ErrorKind::DeviceStatus) {
            return map_status(e.status(), t);
        }
        log_line(std::string("the device stopped answering: ") + e.what());
        drop_connection_locked(t, CKR_DEVICE_ERROR);
        return CKR_DEVICE_ERROR;
    } catch (const std::invalid_argument &) {
        return CKR_ARGUMENTS_BAD;
    }
}

namespace {

/* The saved INFO of a token, if it is not older than kInfoMaxAge. */
bool fresh_info(Token &t, DeviceInfo &out) {
    std::lock_guard<std::mutex> lock(t.info_mu);
    if (!t.info_valid || Clock::now() - t.info_time >= kInfoMaxAge) {
        return false;
    }
    out = t.info;
    return true;
}

/* The last INFO that was saved, however old it is. */
bool last_info(Token &t, DeviceInfo &out) {
    std::lock_guard<std::mutex> lock(t.info_mu);
    if (t.info_valid) {
        out = t.info;
    }
    return t.info_valid;
}

}  // namespace

/* INFO of the device. While a command runs on the connection (a signature takes seconds) the last answer is used. */
bool Module::read_info(Token &t, DeviceInfo &out) {
    if (fresh_info(t, out)) {
        return true;
    }
    std::string port;
    {
        std::lock_guard<std::mutex> lock(mu_);
        port = t.port;
    }
    std::unique_lock<std::mutex> lock(t.dev_mu, std::try_to_lock);
    if (!lock.owns_lock()) {
        return last_info(t, out);
    }
    if (query_info(t, port, out)) {
        return true;
    }
    return last_info(t, out);
}

/* Asks the device for INFO, over the open connection or, with none, over a short one. Called with dev_mu held. */
bool Module::query_info(Token &t, const std::string &port, DeviceInfo &out) {
    try {
        DeviceInfo info;
        if (t.device) {
            info = t.device->info();
        } else {
            std::unique_ptr<Transport> transport = provider_->open_transport(port);
            std::unique_ptr<Device> device = Device::open(*transport, t.key);
            info = device->info();
        }
        std::lock_guard<std::mutex> lock(t.info_mu);
        t.info = info;
        t.info_valid = true;
        t.info_time = Clock::now();
        out = info;
        return true;
    } catch (const PortBusyError &) {
        log_line("the port is busy, the token info of " + t.serial + " is not read");
    } catch (const IoError &e) {
        log_line(std::string("cannot read the token info: ") + e.what());
        if (t.device) {
            drop_connection_locked(t, CKR_DEVICE_REMOVED);
        }
    } catch (const std::exception &e) {
        log_line(std::string("cannot read the token info: ") + e.what());
    }
    return false;
}

/* ---- slots and tokens ---- */

CK_RV Module::get_slot_list(CK_BBOOL token_present, CK_SLOT_ID_PTR list, CK_ULONG_PTR count) {
    if (!count) {
        return CKR_ARGUMENTS_BAD;
    }
    scan(true);
    std::vector<CK_SLOT_ID> ids;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (const std::shared_ptr<Token> &t : tokens_) {
            if (!token_present || t->present.load()) {
                ids.push_back(t->id);
            }
        }
    }
    if (!list) {
        *count = ids.size();
        return CKR_OK;
    }
    if (*count < ids.size()) {
        *count = ids.size();
        return CKR_BUFFER_TOO_SMALL;
    }
    std::copy(ids.begin(), ids.end(), list);
    *count = ids.size();
    return CKR_OK;
}

CK_RV Module::get_slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info) {
    if (!info) {
        return CKR_ARGUMENTS_BAD;
    }
    scan_if_stale();
    std::shared_ptr<Token> t = find_token(slot);
    if (!t) {
        return CKR_SLOT_ID_INVALID;
    }
    std::memset(info, 0, sizeof *info);
    pad(info->slotDescription, branding::slot_description(t->serial));
    pad(info->manufacturerID, branding::kManufacturer);
    info->flags = CKF_REMOVABLE_DEVICE | CKF_HW_SLOT | (t->present.load() ? CKF_TOKEN_PRESENT : 0);
    info->hardwareVersion.major = tectrosigner::kHardwareVersionMajor;
    info->hardwareVersion.minor = tectrosigner::kHardwareVersionMinor;
    if (t->present.load()) {
        std::lock_guard<std::mutex> lock(t->info_mu);
        if (t->info_valid) {
            info->firmwareVersion.major = t->info.firmware_major;
            info->firmwareVersion.minor = t->info.firmware_minor;
        }
    }
    return CKR_OK;
}

CK_RV Module::get_token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR out) {
    if (!out) {
        return CKR_ARGUMENTS_BAD;
    }
    scan_if_stale();
    std::shared_ptr<Token> t = find_token(slot);
    if (!t) {
        return CKR_SLOT_ID_INVALID;
    }
    if (!t->present.load()) {
        return CKR_TOKEN_NOT_PRESENT;
    }

    DeviceInfo info;
    const bool have_info = read_info(*t, info);

    std::memset(out, 0, sizeof *out);
    pad(out->label, branding::token_label(t->serial));
    pad(out->manufacturerID, branding::kManufacturer);
    pad(out->model, branding::kProduct);
    pad(out->serialNumber, t->serial);
    pad(out->utcTime, "");
    out->hardwareVersion.major = tectrosigner::kHardwareVersionMajor;
    out->hardwareVersion.minor = tectrosigner::kHardwareVersionMinor;
    CK_FLAGS flags = CKF_RNG | CKF_LOGIN_REQUIRED | CKF_WRITE_PROTECTED;
    if (have_info) {
        if (info.state != DeviceState::Uninitialized) {
            flags |= CKF_TOKEN_INITIALIZED;
        }
        if (info.state == DeviceState::Ready) {
            flags |= CKF_USER_PIN_INITIALIZED;
        }
        if (info.state == DeviceState::Tampered || info.state == DeviceState::StorageError) {
            flags |= CKF_ERROR_STATE;
        }
        out->firmwareVersion.major = info.firmware_major;
        out->firmwareVersion.minor = info.firmware_minor;
    }
    if (t->error_state.load()) {
        flags |= CKF_ERROR_STATE;
    }
    if (t->pin_locked.load()) {
        flags |= CKF_USER_PIN_LOCKED;
    }
    const int tries = t->tries_left.load();
    if (tries == 1) {
        flags |= CKF_USER_PIN_FINAL_TRY;
    } else if (tries >= 2 && tries <= 3) {
        flags |= CKF_USER_PIN_COUNT_LOW;
    }
    out->flags = flags;
    out->ulMaxSessionCount = CK_EFFECTIVELY_INFINITE;
    out->ulSessionCount = static_cast<CK_ULONG>(t->sessions.load());
    out->ulMaxRwSessionCount = 0;
    out->ulRwSessionCount = 0;
    out->ulMaxPinLen = tectrosigner::kSecretMaxBytes;
    out->ulMinPinLen = tectrosigner::kSecretMinBytes;
    out->ulTotalPublicMemory = CK_UNAVAILABLE_INFORMATION;
    out->ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
    out->ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION;
    out->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
    return CKR_OK;
}

CK_RV Module::get_mechanism_list(CK_SLOT_ID slot, CK_MECHANISM_TYPE_PTR list, CK_ULONG_PTR count) {
    if (!count) {
        return CKR_ARGUMENTS_BAD;
    }
    scan_if_stale();
    std::shared_ptr<Token> t = find_token(slot);
    if (!t) {
        return CKR_SLOT_ID_INVALID;
    }
    if (!t->present.load()) {
        return CKR_TOKEN_NOT_PRESENT;
    }
    if (!list) {
        *count = 1;
        return CKR_OK;
    }
    if (*count < 1) {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    list[0] = CKM_ML_DSA;
    *count = 1;
    return CKR_OK;
}

CK_RV Module::get_mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    if (!info) {
        return CKR_ARGUMENTS_BAD;
    }
    scan_if_stale();
    std::shared_ptr<Token> t = find_token(slot);
    if (!t) {
        return CKR_SLOT_ID_INVALID;
    }
    if (!t->present.load()) {
        return CKR_TOKEN_NOT_PRESENT;
    }
    if (type != CKM_ML_DSA) {
        return CKR_MECHANISM_INVALID;
    }
    info->ulMinKeySize = 2592;
    info->ulMaxKeySize = 2592;
    info->flags = CKF_HW | CKF_SIGN | CKF_VERIFY;
    return CKR_OK;
}

CK_RV Module::wait_for_slot_event(CK_FLAGS flags, CK_SLOT_ID_PTR slot) {
    if (!slot) {
        return CKR_ARGUMENTS_BAD;
    }
    std::unique_lock<std::mutex> lock(mu_);
    waiters_++;

    struct Leave {
        Module &m;

        ~Leave() {
            m.waiters_--;
            m.cv_.notify_all();
        }
    } leave{*this};

    for (;;) {
        if (finalized_) {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        lock.unlock();
        scan(true);
        lock.lock();
        if (finalized_) {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        for (const std::shared_ptr<Token> &t : tokens_) {
            if (t->event_pending) {
                t->event_pending = false;
                *slot = t->id;
                return CKR_OK;
            }
        }
        if (flags & CKF_DONT_BLOCK) {
            return CKR_NO_EVENT;
        }
        cv_.wait_for(lock, std::chrono::milliseconds(500));
    }
}

/* ---- sessions ---- */

std::shared_ptr<Session> Module::find_session(CK_SESSION_HANDLE h) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = sessions_.find(h);
    return it == sessions_.end() ? nullptr : it->second;
}

CK_RV Module::open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_SESSION_HANDLE_PTR out) {
    if (!out) {
        return CKR_ARGUMENTS_BAD;
    }
    scan_if_stale();
    std::shared_ptr<Token> t = find_token(slot);
    if (!t) {
        return CKR_SLOT_ID_INVALID;
    }
    if (!t->present.load()) {
        return CKR_TOKEN_NOT_PRESENT;
    }
    if (!(flags & CKF_SERIAL_SESSION)) {
        return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    }
    if (flags & CKF_RW_SESSION) {
        return CKR_TOKEN_WRITE_PROTECTED;
    }

    std::string port;
    {
        std::lock_guard<std::mutex> lock(mu_);
        port = t->port;
    }
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(t->dev_mu);
        if (!t->device) {
            const CK_RV rv = connect_locked(*t, port);
            if (rv != CKR_OK) {
                return rv;
            }
        }
        t->sessions++;
        generation = t->generation.load();
    }
    auto s = std::make_shared<Session>();
    s->token = t;
    s->generation = generation;
    std::lock_guard<std::mutex> lock(mu_);
    if (finalized_) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    s->handle = next_session_++;
    sessions_[s->handle] = s;
    *out = s->handle;
    return CKR_OK;
}

/* One session less on its token. The last one logs out and closes the port. */
void Module::release_session(const Session &s) {
    Token &t = *s.token;
    std::lock_guard<std::mutex> lock(t.dev_mu);
    if (s.generation != t.generation.load()) {
        return; /* the connection of this session is gone already */
    }
    if (--t.sessions <= 0) {
        close_connection_locked(t);
    }
}

CK_RV Module::close_session(CK_SESSION_HANDLE h) {
    std::shared_ptr<Session> s;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = sessions_.find(h);
        if (it == sessions_.end()) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        s = it->second;
        sessions_.erase(it);
    }
    release_session(*s);
    return CKR_OK;
}

CK_RV Module::close_all_sessions(CK_SLOT_ID slot) {
    std::shared_ptr<Token> t = find_token(slot);
    if (!t) {
        return CKR_SLOT_ID_INVALID;
    }
    std::vector<std::shared_ptr<Session>> closing;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            if (it->second->token == t) {
                closing.push_back(it->second);
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const std::shared_ptr<Session> &s : closing) {
        release_session(*s);
    }
    return CKR_OK;
}

CK_RV Module::get_session_info(CK_SESSION_HANDLE h, CK_SESSION_INFO_PTR info) {
    if (!info) {
        return CKR_ARGUMENTS_BAD;
    }
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    Token &t = *s->token;
    if (s->generation != t.generation.load()) {
        return t.lost_rv.load();
    }
    if (!t.present.load()) {
        return CKR_DEVICE_REMOVED;
    }
    info->slotID = t.id;
    info->state = t.logged_in.load() ? CKS_RO_USER_FUNCTIONS : CKS_RO_PUBLIC_SESSION;
    info->flags = CKF_SERIAL_SESSION;
    info->ulDeviceError = 0;
    return CKR_OK;
}

CK_RV Module::session_cancel(CK_SESSION_HANDLE h, CK_FLAGS flags) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (flags & CKF_FIND_OBJECTS) {
        s->find.reset();
    }
    if (flags & CKF_SIGN) {
        s->sign.reset();
    }
    if (flags & CKF_VERIFY) {
        s->verify.reset();
    }
    return CKR_OK;
}

CK_RV Module::session_state(const Session &s) {
    Token &t = *s.token;
    if (s.generation != t.generation.load()) {
        return t.lost_rv.load();
    }
    if (!t.present.load()) {
        return CKR_DEVICE_REMOVED;
    }
    return CKR_OK;
}

/* ---- login ---- */

CK_RV Module::login(CK_SESSION_HANDLE h, CK_USER_TYPE type, const uint8_t *pin, CK_ULONG pin_len) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (type == CKU_CONTEXT_SPECIFIC) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    if (type != CKU_USER) {
        return CKR_USER_TYPE_INVALID;
    }
    if (!pin && pin_len) {
        return CKR_ARGUMENTS_BAD;
    }
    if (pin_len < tectrosigner::kSecretMinBytes || pin_len > tectrosigner::kSecretMaxBytes) {
        return CKR_PIN_LEN_RANGE;
    }

    return use_device(s, [&](Device &d, Token &t) -> CK_RV {
        if (t.logged_in.load()) {
            return CKR_USER_ALREADY_LOGGED_IN;
        }
        Secret secret(ByteView(pin, static_cast<size_t>(pin_len)));
        const LoginResult r = d.login(Role::User, secret);
        if (r.status == 34) {
            /* no PIN was set, or the state of the device does not allow a login */
            return d.info().state == DeviceState::Uninitialized ? CKR_USER_PIN_NOT_INITIALIZED : CKR_DEVICE_ERROR;
        }
        if (r.status == 0) {
            t.login_epoch++;
            t.logged_in = true;
            t.tries_left = r.tries_left;
            t.pin_locked = false;
            return CKR_OK;
        }
        if (r.status == 31) {
            t.tries_left = r.tries_left;
            return CKR_PIN_INCORRECT;
        }
        if (r.status == 32) {
            t.tries_left = 0;
            t.pin_locked = true;
            return CKR_PIN_LOCKED;
        }
        return map_status(r.status, t);
    });
}

CK_RV Module::logout(CK_SESSION_HANDLE h) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    return use_device(s, [&](Device &d, Token &t) -> CK_RV {
        if (!t.logged_in.load()) {
            return CKR_USER_NOT_LOGGED_IN;
        }
        d.logout();
        t.logged_in = false;
        t.login_epoch++;
        {
            std::lock_guard<std::mutex> lock(t.obj_mu);
            t.objects.clear();
        }
        return CKR_OK;
    });
}

/* ---- random data ---- */

CK_RV Module::generate_random(CK_SESSION_HANDLE h, CK_BYTE_PTR out, CK_ULONG len) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!out && len) {
        return CKR_ARGUMENTS_BAD;
    }
    if (len > kMaxRandomRequest) {
        return CKR_DATA_LEN_RANGE;
    }
    return use_device(s, [&](Device &d, Token &) -> CK_RV {
        CK_ULONG done = 0;
        while (done < len) {
            Bytes block = d.random_block(RandomSource::Entropy);
            const CK_ULONG n = std::min<CK_ULONG>(len - done, block.size());
            std::memcpy(out + done, block.data(), n);
            done += n;
            crypto::cleanse(block); /* what was not handed out is not kept */
        }
        return CKR_OK;
    });
}

}  // namespace pkcs11
}  // namespace tectrosigner
