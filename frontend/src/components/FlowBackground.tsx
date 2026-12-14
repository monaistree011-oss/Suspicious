import React from 'react';
import { LiquidChrome } from './LiquidChrome';
import './FlowBackground.css';

export const FlowBackground: React.FC = () => (
  <div className="flow-background" aria-hidden="true">
    <LiquidChrome baseColor={[0.1, 0.1, 0.1]} speed={1} amplitude={0.6} interactive />
    <div className="flow-overlay" />
  </div>
);
