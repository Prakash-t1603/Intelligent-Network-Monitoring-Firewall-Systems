import { MapContainer, TileLayer, CircleMarker, Tooltip } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import { Attack } from './types';

interface Props {
  attacks: Attack[];
}

export default function AttackMap({ attacks }: Props) {
  return (
    <MapContainer center={[20, 0]} zoom={2} style={{ height: '300px', width: '100%' }}>
      <TileLayer url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png" />
      {attacks.map((att, idx) => (
        <CircleMarker
          key={idx}
          center={[att.lat, att.lon]}
          radius={Math.min(att.severity / 2, 20)}
          color="red"
          fillColor="#f00"
          fillOpacity={0.5}
        >
          <Tooltip>{att.country || 'Unknown'}</Tooltip>
        </CircleMarker>
      ))}
    </MapContainer>
  );
}