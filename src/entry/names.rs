//! The names that a peer's certificate has to be for.

use super::*;

entry! {
    pub fn _SSL_set1_host(ssl: *mut SSL, hostname: *const c_char) -> c_int {
        let hostname = cstr_from_ptr(hostname);
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().added_ips.clear();
        let done = ssl.get().verify_param.set_host(hostname);
        done as c_int
    }
}

entry! {
    pub fn _SSL_add1_host(ssl: *mut SSL, hostname: *const c_char) -> c_int {
        let hostname = cstr_from_ptr(hostname);
        let ssl = try_clone_arc!(ssl);
        let result = ssl.get().verify_param.add_host(hostname);
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_set1_dnsname(ssl: *mut SSL, name: *const c_char) -> c_int {
        let name = cstr_from_ptr(name);
        try_clone_arc!(ssl).get().verify_param.set_dns_name(name) as c_int
    }
}

entry! {
    pub fn _SSL_add1_dnsname(ssl: *mut SSL, name: *const c_char) -> c_int {
        let name = try_cstr!(name);
        try_clone_arc!(ssl).get().verify_param.add_dns_name(name) as c_int
    }
}

entry! {
    pub fn _SSL_set1_ipaddr(ssl: *mut SSL, address: *const c_char) -> c_int {
        let address = cstr_from_ptr(address);
        let ssl = try_clone_arc!(ssl);
        let done = ssl.get().verify_param.set_ip(address);
        if done {
            ssl.get_mut().added_ips.clear();
        }
        done as c_int
    }
}

entry! {
    pub fn _SSL_add1_ipaddr(ssl: *mut SSL, address: *const c_char) -> c_int {
        let address = try_cstr!(address);
        let ssl = try_clone_arc!(ssl);
        let done = ssl.get().verify_param.add_ip(address);
        if done {
            ssl.get_mut().added_ips.push(address.to_bytes().to_vec());
        }
        done as c_int
    }
}
