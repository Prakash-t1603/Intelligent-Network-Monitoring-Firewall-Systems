import { useState, useEffect } from 'react';
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts';
import AttackMap from './AttackMap';
import { Packet, Attack } from './types';

function App() {
  const [packets, setPackets] = useState<Packet[]>([]);
  const [blockedIps, setBlockedIps] = useState<string[]>([]);
  const [packetCount, setPacketCount] = useState<number>(0);
  const [running, setRunning] = useState<boolean>(false);
  const [manualIp, setManualIp] = useState('');
  const [searchIp, setSearchIp] = useState('');
  const [selectedBlockedIp, setSelectedBlockedIp] = useState<string | null>(null);
  const [trafficHistory, setTrafficHistory] = useState<{ time: string; packets: number }[]>([]);
  const [attacks, setAttacks] = useState<Attack[]>([]);
  const [token, setToken] = useState<string | null>(localStorage.getItem('token'));

  // Login modal state (simplified)
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  useEffect(() => {
    if (!token) return;
    const fetchStatus = async () => {
      try {
        const res = await fetch('/api/status', {
          headers: { Authorization: `Bearer ${token}` }
        });
        const data = await res.json();
        setRunning(data.running);
      } catch (err) { console.error(err); }
    };
    const fetchStats = async () => {
      try {
        const res = await fetch('/api/stats', {
          headers: { Authorization: `Bearer ${token}` }
        });
        const data = await res.json();
        setPacketCount(data.packet_count);
        setBlockedIps(data.blocked_ips);
      } catch (err) { console.error(err); }
    };
    const fetchAttacks = async () => {
      try {
        const res = await fetch('/api/attack-map', {
          headers: { Authorization: `Bearer ${token}` }
        });
        const data = await res.json();
        setAttacks(data.map((a: any) => ({ ...a, severity: 50 })));
      } catch (err) { console.error(err); }
    };
    fetchStatus();
    fetchStats();
    fetchAttacks();
    const interval = setInterval(() => {
      fetchStats();
      fetchAttacks();
    }, 5000);
    return () => clearInterval(interval);
  }, [token]);

  useEffect(() => {
    if (!token) return;
    const eventSource = new EventSource(`/api/stream?token=${token}`);
    eventSource.onmessage = (event) => {
      try {
        const data: Packet = JSON.parse(event.data);
        setPackets((prev) => [...prev, data].slice(-100));
      } catch (err) { console.error(err); }
    };
    return () => eventSource.close();
  }, [token]);

  useEffect(() => {
    if (!token) return;
    const interval = setInterval(async () => {
      try {
        const res = await fetch('/api/traffic-stats', {
          headers: { Authorization: `Bearer ${token}` }
        });
        const data = await res.json();
        setTrafficHistory(data);
      } catch (err) { console.error(err); }
    }, 1000);
    return () => clearInterval(interval);
  }, [token]);

  const login = async () => {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    if (res.ok) {
      const data = await res.json();
      localStorage.setItem('token', data.access_token);
      setToken(data.access_token);
    } else {
      alert('Login failed');
    }
  };

  const logout = () => {
    localStorage.removeItem('token');
    setToken(null);
  };

  const startFirewall = async () => {
    if (!token) return;
    await fetch('/api/start', { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
    setRunning(true);
  };

  const stopFirewall = async () => {
    if (!token) return;
    await fetch('/api/stop', { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
    setRunning(false);
  };

  const manualBlock = async () => {
    if (!token || !manualIp) return;
    await fetch('/api/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ ip: manualIp })
    });
    setManualIp('');
  };

  const unblockSelected = async () => {
    if (!token || !selectedBlockedIp) return;
    await fetch('/api/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ ip: selectedBlockedIp })
    });
    setSelectedBlockedIp(null);
  };

  if (!token) {
    return (
      <div className="container" style={{ maxWidth: '400px', marginTop: '100px' }}>
        <h1>Login</h1>
        <input type="text" placeholder="Username" value={username} onChange={e => setUsername(e.target.value)} /><br/>
        <input type="password" placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} /><br/>
        <button onClick={login}>Login</button>
      </div>
    );
  }

  return (
    <div className="container">
      <h1>CYBER FIREWALL PRO <button onClick={logout} style={{ float: 'right' }}>Logout</button></h1>
      
      <div className="dashboard-stats">
        <div className="packets">Packets: {packetCount}</div>
        <div className="blocked">Blocked IPs: {blockedIps.length}</div>
        <div>Status: <span style={{ color: running ? 'lime' : 'red' }}>{running ? 'RUNNING' : 'STOPPED'}</span></div>
      </div>

      <div className="chart-container">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={trafficHistory}>
            <XAxis dataKey="time" stroke="#00ff00" />
            <YAxis stroke="#00ff00" />
            <Tooltip />
            <Line type="monotone" dataKey="packets" stroke="#00ff00" dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>

      <AttackMap attacks={attacks} />

      <div className="table-container">
        <table>
          <thead>
            <tr>
              <th>Direction</th><th>Source</th><th>Destination</th><th>Host</th><th>App</th>
              <th>Country</th><th>City</th><th>Org</th><th>Port</th><th>Size</th>
            </tr>
          </thead>
          <tbody>
            {packets.map((p, idx) => (
              <tr key={idx} className={p.alert !== "NORMAL" ? "alert-row" : ""}>
                <td>{p.direction}</td><td>{p.src}</td><td>{p.dst}</td><td>{p.host}</td>
                <td>{p.app || "Unknown"}</td><td>{p.country || "Unknown"}</td><td>{p.city || "Unknown"}</td>
                <td>{p.org || "Unknown"}</td><td>{p.port}</td><td>{p.size}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="controls-section">
        <div className="panel">
          <h3>Controls</h3>
          <button className="btn-start" onClick={startFirewall} disabled={running}>START</button>
          <button className="btn-stop" onClick={stopFirewall} disabled={!running}>STOP</button>
        </div>
        <div className="panel">
          <h3>Blocked IPs</h3>
          <ul className="blocked-list">
            {blockedIps.map(ip => (
              <li key={ip} className={selectedBlockedIp === ip ? 'selected' : ''} onClick={() => setSelectedBlockedIp(ip)}>
                {ip}
              </li>
            ))}
          </ul>
        </div>
        <div className="panel">
          <h3>Manual Block</h3>
          <input type="text" value={manualIp} onChange={e => setManualIp(e.target.value)} placeholder="IP to block" />
          <button className="btn-block" onClick={manualBlock}>BLOCK</button>
          <div style={{ marginTop: '10px' }}>
            <input type="text" value={searchIp} onChange={e => setSearchIp(e.target.value)} placeholder="Search IP" />
            <button className="btn-search" onClick={() => {
              if (blockedIps.includes(searchIp)) setSelectedBlockedIp(searchIp);
              else alert('Not found');
            }}>SEARCH</button>
            <button className="btn-unblock" onClick={unblockSelected} disabled={!selectedBlockedIp}>UNBLOCK</button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;